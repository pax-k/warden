//go:build linux

// Package nftables blocks IPs with kernel nftables sets that have per-element
// timeouts, so bans expire on their own even if warden dies.
//
// Layout (all owned by warden, nothing else is touched):
//
//	table inet warden {
//	  set blocked4 { type ipv4_addr; flags timeout; }
//	  set blocked6 { type ipv6_addr; flags timeout; }
//	  set feeds4   { type ipv4_addr; flags interval; }
//	  set feeds6   { type ipv6_addr; flags interval; }
//	  chain prerouting { type filter hook prerouting priority raw; policy accept;
//	    ip  saddr @blocked4 counter drop
//	    ip6 saddr @blocked6 counter drop
//	    ip  saddr @feeds4 counter drop
//	    ip6 saddr @feeds6 counter drop
//	  }
//	}
//
// The prerouting/raw hook drops before conntrack and DNAT, so it also covers
// traffic forwarded to containers (e.g. Docker-published ports).
//
// Feed sets (block_set, ADR 0007) share feeds4/feeds6: the actuator keeps
// each promoted feed's prefixes and, on every change, replaces the sets'
// contents with their union in one netlink batch, so the kernel switches
// atomically from the old set to the new one. Their expiry is enforced by the
// enforcer (Local.Run), not by element timeouts.
package nftables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sync"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("actuator.nftables", func() module.Module { return &Actuator{} })
	module.DeclareSends("actuator.nftables", module.SendsNothing, "")
}

type config struct {
	Table string `yaml:"table"`
}

type Actuator struct {
	mu    sync.Mutex
	table *nft.Table
	set4  *nft.Set
	set6  *nft.Set
	feed4 *nft.Set
	feed6 *nft.Set
	feeds map[string][]netip.Prefix // promoted feed sets in place, by name
	clock clock.Clock
	ready bool
}

// tableRE limits the table name to warden's own namespace. Reconcile deletes
// and rebuilds the whole table, so `table: filter` would wipe the host's own
// rules. (google/nftables cannot tag a table as warden's.)
var tableRE = regexp.MustCompile(`^warden[a-z0-9_-]{0,24}$`)

func (a *Actuator) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Table: "warden"}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if !tableRE.MatchString(cfg.Table) {
		return fmt.Errorf("actuator.nftables table: %q must start with \"warden\" (warden replaces the whole table on reconcile)", cfg.Table)
	}
	a.clock = d.Clock
	if a.clock == nil {
		a.clock = clock.Real{}
	}
	a.table = &nft.Table{Family: nft.TableFamilyINet, Name: cfg.Table}
	a.set4 = &nft.Set{Table: a.table, Name: "blocked4", KeyType: nft.TypeIPAddr, HasTimeout: true}
	a.set6 = &nft.Set{Table: a.table, Name: "blocked6", KeyType: nft.TypeIP6Addr, HasTimeout: true}
	a.feed4 = &nft.Set{Table: a.table, Name: "feeds4", KeyType: nft.TypeIPAddr, Interval: true}
	a.feed6 = &nft.Set{Table: a.table, Name: "feeds6", KeyType: nft.TypeIP6Addr, Interval: true}
	a.feeds = map[string][]netip.Prefix{}
	return nil
}

// dial opens a netlink connection with buffers large enough for big feed
// set batches (the defaults overflow silently at a few thousand elements).
func dial() (*nft.Conn, error) {
	return nft.New(nft.WithSockOptions(func(c *netlink.Conn) error {
		if err := c.SetWriteBuffer(sockBuf); err != nil {
			return err
		}
		return c.SetReadBuffer(sockBuf)
	}))
}

const sockBuf = 32 << 20

func (a *Actuator) Kinds() []model.ActionKind {
	return []model.ActionKind{model.ActBlockIP, model.ActBlockSet}
}

func (a *Actuator) tableExists(c *nft.Conn) (bool, error) {
	ts, err := c.ListTablesOfFamily(nft.TableFamilyINet)
	if err != nil {
		return false, err
	}
	for _, t := range ts {
		if t.Name == a.table.Name {
			return true, nil
		}
	}
	return false, nil
}

// build queues table, sets, chain and rules on c (does not flush).
func (a *Actuator) build(c *nft.Conn) error {
	c.AddTable(a.table)
	if err := c.AddSet(a.set4, nil); err != nil {
		return err
	}
	if err := c.AddSet(a.set6, nil); err != nil {
		return err
	}
	if err := c.AddSet(a.feed4, nil); err != nil {
		return err
	}
	if err := c.AddSet(a.feed6, nil); err != nil {
		return err
	}
	policy := nft.ChainPolicyAccept
	chain := c.AddChain(&nft.Chain{
		Name:     "prerouting",
		Table:    a.table,
		Type:     nft.ChainTypeFilter,
		Hooknum:  nft.ChainHookPrerouting,
		Priority: nft.ChainPriorityRaw,
		Policy:   &policy,
	})
	rule := func(proto byte, off, ln uint32, set *nft.Set) *nft.Rule {
		return &nft.Rule{Table: a.table, Chain: chain, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: ln},
			&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		}}
	}
	c.AddRule(rule(unix.NFPROTO_IPV4, 12, 4, a.set4))
	c.AddRule(rule(unix.NFPROTO_IPV6, 8, 16, a.set6))
	c.AddRule(rule(unix.NFPROTO_IPV4, 12, 4, a.feed4))
	c.AddRule(rule(unix.NFPROTO_IPV6, 8, 16, a.feed6))
	return nil
}

// feedElements encodes the union of every feed as interval elements: each
// merged range [from, to] is a start element and an end element at to+1.
func (a *Actuator) feedElements() (v4, v6 []nft.SetElement) {
	var b netipx.IPSetBuilder
	for _, ps := range a.feeds {
		for _, p := range ps {
			b.AddPrefix(p)
		}
	}
	set, _ := b.IPSet()
	for _, r := range set.Ranges() {
		els := []nft.SetElement{{Key: r.From().AsSlice()}}
		if next := r.To().Next(); next.IsValid() && next.Is4() == r.To().Is4() {
			els = append(els, nft.SetElement{Key: next.AsSlice(), IntervalEnd: true})
		}
		if r.From().Is4() {
			v4 = append(v4, els...)
		} else {
			v6 = append(v6, els...)
		}
	}
	return v4, v6
}

// queueFeeds replaces both feed sets' contents on c (does not flush) and
// returns how many elements each set must hold afterwards.
func (a *Actuator) queueFeeds(c *nft.Conn) (n4, n6 int, err error) {
	c.FlushSet(a.feed4)
	c.FlushSet(a.feed6)
	v4, v6 := a.feedElements()
	if err := addChunked(c, a.feed4, v4); err != nil {
		return 0, 0, err
	}
	return len(v4), len(v6), addChunked(c, a.feed6, v6)
}

// verifyFeeds reads both feed sets back after a flush: a batch the kernel
// dropped without an error must not be reported as applied.
func (a *Actuator) verifyFeeds(c *nft.Conn, n4, n6 int) error {
	for _, x := range []struct {
		set  *nft.Set
		want int
	}{{a.feed4, n4}, {a.feed6, n6}} {
		got, err := c.GetSetElements(x.set)
		if err != nil {
			return fmt.Errorf("read back %s: %w", x.set.Name, err)
		}
		if len(got) != x.want {
			return fmt.Errorf("%s holds %d elements after the swap, want %d", x.set.Name, len(got), x.want)
		}
	}
	return nil
}

// swapFeeds replaces the feed sets with the current union and checks it.
func (a *Actuator) swapFeeds(c *nft.Conn) error {
	n4, n6, err := a.queueFeeds(c)
	if err != nil {
		return err
	}
	if err := c.Flush(); err != nil {
		return err
	}
	return a.verifyFeeds(c, n4, n6)
}

// elementChunk bounds the elements per netlink message. One message with tens
// of thousands of elements is dropped without an error; several messages in
// the same batch still commit atomically. An interval's start and end stay in
// the same message (the chunk size is even and elements come in pairs, or a
// lone final start).
const elementChunk = 1024

func addChunked(c *nft.Conn, set *nft.Set, els []nft.SetElement) error {
	for len(els) > 0 {
		n := min(elementChunk, len(els))
		if n < len(els) && els[n-1].IntervalEnd == false {
			n-- // keep a start with its end
		}
		if err := c.SetAddElements(set, els[:n]); err != nil {
			return err
		}
		els = els[n:]
	}
	return nil
}

// hasFeedSets reports whether an existing table already has the feed sets
// (a table made by an older warden has not; Reconcile rebuilds it).
func (a *Actuator) hasFeedSets(c *nft.Conn) bool {
	_, err := c.GetSetByName(a.table, a.feed4.Name)
	return err == nil
}

func parsePrefixes(ss []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func (a *Actuator) applySet(act model.Action) (model.Receipt, error) {
	if act.Set == nil {
		return model.Receipt{}, errors.New("block_set without prefixes")
	}
	ps, err := parsePrefixes(act.Set.Prefixes)
	if err != nil {
		return model.Receipt{}, err
	}
	c, err := dial()
	if err != nil {
		return model.Receipt{}, err
	}
	defer c.CloseLasting()
	if err := a.ensure(c); err != nil {
		return model.Receipt{}, err
	}
	if !a.hasFeedSets(c) {
		return model.Receipt{}, errors.New("nftables table predates feed sets; it is rebuilt on the next reconcile")
	}
	prev, had := a.feeds[act.Target]
	a.feeds[act.Target] = ps
	if err := a.swapFeeds(c); err != nil {
		if had {
			a.feeds[act.Target] = prev
		} else {
			delete(a.feeds, act.Target)
		}
		a.ready = false
		return model.Receipt{}, fmt.Errorf("nftables feed set: %w", err)
	}
	now := a.clock.Now()
	return model.Receipt{ActionID: act.ID, Kind: act.Kind, Target: act.Target, Applied: now, Expires: now.Add(act.TTL)}, nil
}

func (a *Actuator) revertSet(r model.Receipt) error {
	if _, ok := a.feeds[r.Target]; !ok {
		return nil
	}
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.CloseLasting()
	prev := a.feeds[r.Target]
	delete(a.feeds, r.Target)
	if err := a.swapFeeds(c); err != nil {
		a.feeds[r.Target] = prev
		return fmt.Errorf("nftables feed set: %w", err)
	}
	return nil
}

// ensure creates the table if missing, without touching an existing one
// (so an enforcer restart keeps current bans).
func (a *Actuator) ensure(c *nft.Conn) error {
	if a.ready {
		return nil
	}
	ok, err := a.tableExists(c)
	if err != nil {
		return err
	}
	if !ok {
		if err := a.build(c); err != nil {
			return err
		}
		if err := c.Flush(); err != nil {
			return fmt.Errorf("nftables setup: %w", err)
		}
	}
	a.ready = true
	return nil
}

func (a *Actuator) element(target string, ttl time.Duration) (*nft.Set, nft.SetElement, error) {
	addr, err := netip.ParseAddr(target)
	if err != nil {
		return nil, nft.SetElement{}, err
	}
	addr = addr.Unmap()
	el := nft.SetElement{Key: addr.AsSlice(), Timeout: ttl}
	if addr.Is4() {
		return a.set4, el, nil
	}
	return a.set6, el, nil
}

func (a *Actuator) Apply(_ context.Context, act model.Action) (model.Receipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if act.Kind == model.ActBlockSet {
		return a.applySet(act)
	}
	c, err := dial()
	if err != nil {
		return model.Receipt{}, err
	}
	defer c.CloseLasting()
	if err := a.ensure(c); err != nil {
		return model.Receipt{}, err
	}
	set, el, err := a.element(act.Target, act.TTL)
	if err != nil {
		return model.Receipt{}, err
	}
	// Re-applying must refresh the timeout, and adding an existing element
	// does not. Add (a no-op if present), delete, add again, all in one
	// batch: the delete always finds the element, and the address is never
	// unbanned in between, even if the batch fails.
	for _, queue := range []func() error{
		func() error { return c.SetAddElements(set, []nft.SetElement{el}) },
		func() error { return c.SetDeleteElements(set, []nft.SetElement{{Key: el.Key}}) },
		func() error { return c.SetAddElements(set, []nft.SetElement{el}) },
	} {
		if err := queue(); err != nil {
			return model.Receipt{}, err
		}
	}
	if err := c.Flush(); err != nil {
		// A kernel that refuses the combined batch applied none of it, so
		// the old ban (if any) is still there. Fall back to delete, then add.
		_ = c.SetDeleteElements(set, []nft.SetElement{{Key: el.Key}})
		_ = c.Flush()
		if err := c.SetAddElements(set, []nft.SetElement{el}); err != nil {
			return model.Receipt{}, err
		}
		if err := c.Flush(); err != nil {
			a.ready = false
			return model.Receipt{}, fmt.Errorf("nftables add: %w", err)
		}
	}
	now := a.clock.Now()
	return model.Receipt{ActionID: act.ID, Kind: act.Kind, Target: act.Target, Applied: now, Expires: now.Add(act.TTL)}, nil
}

// FlushFeeds empties the feed sets of an existing table. The enforcer calls
// it at startup: feed elements have no kernel timeout and a restarted
// enforcer no longer knows when they expire, so they are dropped until the
// daemon reconciles (it does as soon as it sees the enforcer restarted).
// Bans keep their kernel timeouts and are left alone.
func (a *Actuator) FlushFeeds(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.CloseLasting()
	ok, err := a.tableExists(c)
	if err != nil || !ok || !a.hasFeedSets(c) {
		return err
	}
	c.FlushSet(a.feed4)
	c.FlushSet(a.feed6)
	if err := c.Flush(); err != nil {
		return fmt.Errorf("nftables flush feeds: %w", err)
	}
	a.feeds = map[string][]netip.Prefix{}
	return nil
}

func (a *Actuator) Revert(_ context.Context, r model.Receipt) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.Kind == model.ActBlockSet {
		return a.revertSet(r)
	}
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.CloseLasting()
	set, el, err := a.element(r.Target, 0)
	if err != nil {
		return err
	}
	if err := c.SetDeleteElements(set, []nft.SetElement{{Key: el.Key}}); err != nil {
		return err
	}
	if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("nftables delete: %w", err)
	}
	return nil
}

// Reconcile atomically replaces the table with one containing exactly the
// active receipts (with their remaining TTL).
func (a *Actuator) Reconcile(_ context.Context, active []model.Receipt) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.CloseLasting()
	exists, err := a.tableExists(c)
	if err != nil {
		return err
	}
	if exists {
		c.DelTable(a.table)
	}
	if err := a.build(c); err != nil {
		return err
	}
	now := a.clock.Now()
	a.feeds = map[string][]netip.Prefix{}
	// One element per address, with the longest remaining TTL: a duplicate
	// in the batch would fail it.
	bans := map[netip.Addr]time.Duration{}
	for _, r := range active {
		ttl := r.Expires.Sub(now).Truncate(time.Second)
		if ttl <= 0 {
			continue
		}
		if r.Kind == model.ActBlockSet {
			if r.Set != nil {
				if ps, err := parsePrefixes(r.Set.Prefixes); err == nil {
					a.feeds[r.Target] = ps
				}
			}
			continue
		}
		addr, err := netip.ParseAddr(r.Target)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		bans[addr] = max(bans[addr], ttl)
	}
	var v4, v6 []nft.SetElement
	soon := 0 // bans that may time out before they are read back
	for addr, ttl := range bans {
		el := nft.SetElement{Key: addr.AsSlice(), Timeout: ttl}
		if addr.Is4() {
			v4 = append(v4, el)
		} else {
			v6 = append(v6, el)
		}
		if ttl < 10*time.Second {
			soon++
		}
	}
	// Chunked like the feeds: one message with tens of thousands of
	// elements is dropped without an error.
	if err := addChunked(c, a.set4, v4); err != nil {
		return err
	}
	if err := addChunked(c, a.set6, v6); err != nil {
		return err
	}
	n4, n6, err := a.queueFeeds(c)
	if err != nil {
		return err
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("nftables reconcile: %w", err)
	}
	if err := a.verifyFeeds(c, n4, n6); err != nil {
		return fmt.Errorf("nftables reconcile: %w", err)
	}
	if err := a.verifyBans(c, len(v4)+len(v6), soon); err != nil {
		return fmt.Errorf("nftables reconcile: %w", err)
	}
	a.ready = true
	return nil
}

// verifyBans reads both ban sets back after a reconcile. Up to soon elements
// may already have timed out.
func (a *Actuator) verifyBans(c *nft.Conn, want, soon int) error {
	got := 0
	for _, s := range []*nft.Set{a.set4, a.set6} {
		els, err := c.GetSetElements(s)
		if err != nil {
			return fmt.Errorf("read back %s: %w", s.Name, err)
		}
		got += len(els)
	}
	if got > want || got < want-soon {
		return fmt.Errorf("ban sets hold %d elements after reconcile, want %d", got, want)
	}
	return nil
}
