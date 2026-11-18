//go:build linux

// Package nftables blocks IPs with kernel nftables sets that have per-element
// timeouts, so bans expire on their own even if warden dies.
//
// Layout (all owned by warden, nothing else is touched):
//
//	table inet warden {
//	  set blocked4 { type ipv4_addr; flags timeout; }
//	  set blocked6 { type ipv6_addr; flags timeout; }
//	  chain prerouting { type filter hook prerouting priority raw; policy accept;
//	    ip  saddr @blocked4 counter drop
//	    ip6 saddr @blocked6 counter drop
//	  }
//	}
//
// The prerouting/raw hook drops before conntrack and DNAT, so it also covers
// traffic forwarded to containers (e.g. Docker-published ports).
package nftables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() { module.Register("actuator.nftables", func() module.Module { return &Actuator{} }) }

type config struct {
	Table string `yaml:"table"`
}

type Actuator struct {
	mu    sync.Mutex
	table *nft.Table
	set4  *nft.Set
	set6  *nft.Set
	clock clock.Clock
	ready bool
}

func (a *Actuator) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Table: "warden"}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	a.clock = d.Clock
	if a.clock == nil {
		a.clock = clock.Real{}
	}
	a.table = &nft.Table{Family: nft.TableFamilyINet, Name: cfg.Table}
	a.set4 = &nft.Set{Table: a.table, Name: "blocked4", KeyType: nft.TypeIPAddr, HasTimeout: true}
	a.set6 = &nft.Set{Table: a.table, Name: "blocked6", KeyType: nft.TypeIP6Addr, HasTimeout: true}
	return nil
}

func (a *Actuator) Kinds() []model.ActionKind { return []model.ActionKind{model.ActBlockIP} }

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
	c, err := nft.New()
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
	// Delete first so re-applying refreshes the timeout (ignore "not found").
	_ = c.SetDeleteElements(set, []nft.SetElement{{Key: el.Key}})
	_ = c.Flush()
	if err := c.SetAddElements(set, []nft.SetElement{el}); err != nil {
		return model.Receipt{}, err
	}
	if err := c.Flush(); err != nil {
		a.ready = false
		return model.Receipt{}, fmt.Errorf("nftables add: %w", err)
	}
	now := a.clock.Now()
	return model.Receipt{ActionID: act.ID, Kind: act.Kind, Target: act.Target, Applied: now, Expires: now.Add(act.TTL)}, nil
}

func (a *Actuator) Revert(_ context.Context, r model.Receipt) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := nft.New()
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
	c, err := nft.New()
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
	var v4, v6 []nft.SetElement
	for _, r := range active {
		ttl := r.Expires.Sub(now).Truncate(time.Second)
		if ttl <= 0 {
			continue
		}
		set, el, err := a.element(r.Target, ttl)
		if err != nil {
			continue
		}
		if set == a.set4 {
			v4 = append(v4, el)
		} else {
			v6 = append(v6, el)
		}
	}
	if len(v4) > 0 {
		if err := c.SetAddElements(a.set4, v4); err != nil {
			return err
		}
	}
	if len(v6) > 0 {
		if err := c.SetAddElements(a.set6, v6); err != nil {
			return err
		}
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("nftables reconcile: %w", err)
	}
	a.ready = true
	return nil
}
