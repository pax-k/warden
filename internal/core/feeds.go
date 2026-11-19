package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"go4.org/netipx"

	"github.com/pax-k/warden/internal/intel"
	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// Feed sets (ADR 0007): IP lists marked block_set start in monitor mode,
// where warden only reports what they would have dropped. Once an operator
// promotes one, the engine keeps a block_set in the enforcer with the list's
// prefixes, minus never_touch and benign (warninglisted) ranges, and renews
// it on every refresh; a list that stops updating expires.

// Feed modes.
const (
	FeedMonitor = "monitor"
	FeedEnforce = "enforce"
)

// FeedSource is implemented by enrichers that own IP lists (enricher.iplist).
type FeedSource interface {
	Feeds() (dir string, lists []intel.List)
}

// BenignRanges is implemented by enrichers that know benign networks
// (enricher.warninglist); feed sets leave them out.
type BenignRanges interface {
	BenignPrefixes() []netip.Prefix
}

// FeedStatus is what the dashboard and `warden ctl feeds` show per feed.
type FeedStatus struct {
	Name    string    `json:"name"`
	URL     string    `json:"url"`
	Mode    string    `json:"mode" tstype:"'monitor' | 'enforce'"`
	Problem string    `json:"problem,omitempty"`
	Updated time.Time `json:"updated"`  // when the list was last downloaded
	Listed  int       `json:"listed"`   // prefixes in the list
	Blocked int       `json:"blocked"`  // prefixes left after never_touch and benign ranges
	Cut     int       `json:"cut"`      // list prefixes that overlapped never_touch or benign ranges
	SetHash string    `json:"set_hash"` // hash of the prefixes to block
	// In monitor mode: stored events and distinct sources of the last 24h
	// the set would have dropped.
	WouldDrop        int `json:"would_drop"`
	WouldDropSources int `json:"would_drop_sources"`
	// The block_set in place, if any.
	ActionID string     `json:"action_id,omitempty"`
	Status   string     `json:"status,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
	Checked  time.Time  `json:"checked"`
}

// ErrNoFeed is returned for a name that is not a configured block_set list.
var ErrNoFeed = errors.New("no such feed (an enricher.iplist list with block_set: true)")

func (p *Pipeline) feedSource() FeedSource {
	if p == nil {
		return nil
	}
	for _, en := range p.enrichers {
		if f, ok := en.e.(FeedSource); ok {
			return f
		}
	}
	return nil
}

func (p *Pipeline) benignRanges() []netip.Prefix {
	if p == nil {
		return nil
	}
	var out []netip.Prefix
	for _, en := range p.enrichers {
		if b, ok := en.e.(BenignRanges); ok {
			out = append(out, b.BenignPrefixes()...)
		}
	}
	return out
}

// feedModeKey ties a promotion to the feed's name and URL: content changes on
// every refresh and keeps the mode, a different source starts in monitor.
func feedModeKey(l intel.List) string {
	sum := sha256.Sum256([]byte(l.URL))
	return "feed_mode:" + l.Name + "@" + hex.EncodeToString(sum[:6])
}

// plainHTTP reports whether a feed is fetched without TLS. Anyone on the path
// can rewrite such a feed, so it may enrich and monitor but never enforce.
func plainHTTP(l intel.List) bool { return intel.PlainHTTP(l.URL) }

func (e *Engine) feedMode(ctx context.Context, l intel.List) string {
	if plainHTTP(l) {
		return FeedMonitor
	}
	if m, ok, err := e.store.GetState(ctx, feedModeKey(l)); err == nil && ok && m == FeedEnforce {
		return FeedEnforce
	}
	return FeedMonitor
}

func (e *Engine) feedList(name string) (string, intel.List, error) {
	src := e.pipe.feedSource()
	if src == nil {
		return "", intel.List{}, ErrNoFeed
	}
	dir, lists := src.Feeds()
	for _, l := range lists {
		if l.Name == name {
			return dir, l.Defaults(), nil
		}
	}
	return "", intel.List{}, ErrNoFeed
}

// SetFeedMode promotes (enforce) or demotes (monitor) a feed. Operator only:
// the chat agent and the analyst have no way to call it.
func (e *Engine) SetFeedMode(ctx context.Context, name, mode string) (FeedStatus, error) {
	if mode != FeedMonitor && mode != FeedEnforce {
		return FeedStatus{}, fmt.Errorf("mode must be %s or %s", FeedMonitor, FeedEnforce)
	}
	_, l, err := e.feedList(name)
	if err != nil {
		return FeedStatus{}, err
	}
	if mode == FeedEnforce && plainHTTP(l) {
		return FeedStatus{}, fmt.Errorf("%w: feed %s is fetched over plain http, so anyone on the path could rewrite it; use an https:// url to promote it", ErrInvalid, name)
	}
	if err := e.store.SetState(ctx, feedModeKey(l), mode); err != nil {
		return FeedStatus{}, err
	}
	e.log.Info("feed mode changed", "feed", name, "url", l.URL, "mode", mode)
	e.syncFeeds(ctx)
	for _, f := range e.Feeds() {
		if f.Name == name {
			return f, nil
		}
	}
	return FeedStatus{}, ErrNoFeed
}

// Feeds returns the last computed status of every feed.
func (e *Engine) Feeds() []FeedStatus {
	e.feedsMu.Lock()
	defer e.feedsMu.Unlock()
	out := make([]FeedStatus, 0, len(e.feeds))
	for _, f := range e.feeds {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// latestFeedAction returns the newest applied or dry-run block_set of a feed
// that has not expired.
func (e *Engine) latestFeedAction(ctx context.Context, name string, now time.Time) (*store.ActionRow, error) {
	var best *store.ActionRow
	for _, st := range []model.ActionStatus{model.ActionApplied, model.ActionDryRun} {
		rows, err := e.store.ActionsFor(ctx, model.ActBlockSet, name, st)
		if err != nil {
			return nil, err
		}
		for i := range rows {
			r := rows[i]
			if r.Receipt == nil || !r.Receipt.Expires.After(now) {
				continue
			}
			if best == nil || r.Action.Created.After(best.Action.Created) {
				best = &r
			}
		}
	}
	return best, nil
}

// syncFeeds brings every feed's block_set in line with its list and mode.
func (e *Engine) syncFeeds(ctx context.Context) {
	e.feedSyncMu.Lock()
	defer e.feedSyncMu.Unlock()
	src := e.pipe.feedSource()
	if src == nil {
		return
	}
	dir, lists := src.Feeds()
	now := e.clock.Now()
	cut := append(append([]netip.Prefix{}, e.pol.Prefixes()...), e.pipe.benignRanges()...)
	cutKey := prefixesHash(cut)
	var counts map[netip.Addr]int
	out := map[string]FeedStatus{}
	for _, l := range lists {
		l = l.Defaults()
		st := FeedStatus{Name: l.Name, URL: l.URL, Mode: e.feedMode(ctx, l), Checked: now}
		active, err := e.latestFeedAction(ctx, l.Name, now)
		if err != nil {
			st.Problem = err.Error()
			out[l.Name] = st
			continue
		}
		if active != nil {
			st.ActionID, st.Status = active.Action.ID, string(active.Action.Status)
			exp := active.Receipt.Expires
			st.Expires = &exp
		}
		split, meta, err := e.feedSplit(dir, l.Name, cut, cutKey)
		switch {
		case err != nil:
			st.Problem = err.Error()
		case now.Sub(meta.Updated) > l.MaxAge:
			st.Problem = fmt.Sprintf("last downloaded %s, older than max_age %s: not renewed, the set in place expires", meta.Updated.Format(time.RFC3339), l.MaxAge)
		}
		st.Updated, st.Listed = meta.Updated, split.listed
		if st.Problem != "" {
			out[l.Name] = st
			continue
		}
		kept, strs := split.kept, split.strs
		st.Blocked, st.Cut, st.SetHash = len(kept), split.touched, split.hash

		if st.Mode == FeedMonitor {
			if counts == nil {
				if counts, err = e.store.SourceCounts(ctx, now.Add(-24*time.Hour)); err != nil {
					e.log.Error("feed would-drop counts", "err", err)
					counts = map[netip.Addr]int{}
				}
			}
			if set := split.ipSet(); set != nil {
				for a, n := range counts {
					if set.Contains(a) {
						st.WouldDrop += n
						st.WouldDropSources++
					}
				}
			}
			if active != nil && active.Action.Status == model.ActionApplied {
				e.revertFeed(ctx, active, "feed demoted to monitor")
				st.ActionID, st.Status, st.Expires = "", "", nil
			}
			out[l.Name] = st
			continue
		}

		// Enforce: renew when the content changed or a refresh interval has
		// passed since the set was applied (TTL is three refresh intervals).
		ttl := min(3*l.Refresh, e.pol.MaxTTL)
		if active != nil && active.Receipt.Set != nil && active.Receipt.Set.Hash == st.SetHash &&
			now.Sub(active.Receipt.Applied) < l.Refresh {
			out[l.Name] = st
			continue
		}
		if len(kept) == 0 {
			st.Problem = "nothing left to block after never_touch and benign ranges"
			out[l.Name] = st
			continue
		}
		a, err := e.applyFeed(ctx, l, strs, st.SetHash, ttl, active)
		if err != nil {
			st.Problem = err.Error()
		}
		if a.ID != "" {
			st.ActionID, st.Status = a.ID, string(a.Status)
			exp := now.Add(a.TTL)
			st.Expires = &exp
		}
		out[l.Name] = st
	}
	for name := range e.feedCache { // lists removed from config
		if _, ok := out[name]; !ok {
			delete(e.feedCache, name)
		}
	}
	e.feedsMu.Lock()
	e.feeds = out
	e.feedsMu.Unlock()
}

// feedSplitResult is a feed list after cutting never_touch and benign
// ranges out of it. Feed sync caches it per list, keyed by the list's
// content hash and the cut, so an unchanged list is not parsed and split
// again every five minutes.
type feedSplitResult struct {
	meta, cut string // cache key: the list's sha256 and the cut's hash
	listed    int
	kept      []netip.Prefix
	strs      []string
	touched   int
	hash      string
	set       *netipx.IPSet // built on first use (monitor mode)
}

func (r *feedSplitResult) ipSet() *netipx.IPSet {
	if r.set == nil {
		var b netipx.IPSetBuilder
		for _, p := range r.kept {
			b.AddPrefix(p)
		}
		r.set, _ = b.IPSet()
	}
	return r.set
}

// feedSplit returns the list's split, from the cache when the list file and
// the cut are unchanged. Caller holds feedSyncMu.
func (e *Engine) feedSplit(dir, name string, cut []netip.Prefix, cutKey string) (*feedSplitResult, intel.Meta, error) {
	if meta, ok := intel.ReadMeta(dir, name); ok && meta.SHA256 != "" {
		lp, _ := intel.Paths(dir, name)
		if _, err := os.Stat(lp); err != nil {
			delete(e.feedCache, name) // the list went: report the read error below
		} else if r := e.feedCache[name]; r != nil && r.meta == meta.SHA256 && r.cut == cutKey {
			e.Metrics.Inc("warden_feed_split_cache_hits_total")
			return r, meta, nil
		}
	}
	prefixes, meta, err := intel.ReadPrefixes(dir, name)
	if err != nil {
		delete(e.feedCache, name)
		return &feedSplitResult{}, meta, err
	}
	kept, touched := policy.SplitAround(prefixes, cut)
	strs := make([]string, len(kept))
	for i, p := range kept {
		strs[i] = p.String()
	}
	sum := sha256.Sum256([]byte(strings.Join(strs, "\n")))
	r := &feedSplitResult{meta: meta.SHA256, cut: cutKey, listed: len(prefixes), kept: kept, strs: strs, touched: touched, hash: hex.EncodeToString(sum[:])}
	if e.feedCache == nil {
		e.feedCache = map[string]*feedSplitResult{}
	}
	if meta.SHA256 != "" {
		e.feedCache[name] = r
	} else {
		delete(e.feedCache, name)
	}
	return r, meta, nil
}

func prefixesHash(ps []netip.Prefix) string {
	h := sha256.New()
	for _, p := range ps {
		h.Write([]byte(p.String()))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (e *Engine) applyFeed(ctx context.Context, l intel.List, prefixes []string, hash string, ttl time.Duration, prev *store.ActionRow) (model.Action, error) {
	now := e.clock.Now()
	if err := e.store.SaveFeedSet(ctx, l.Name, hash, prefixes, now); err != nil {
		return model.Action{}, err
	}
	p := model.Proposal{
		Kind: model.ActBlockSet, Target: l.Name, TTL: ttl, By: "feed:" + l.Name,
		Reason: fmt.Sprintf("feed %s (%s): %d prefixes", l.Name, l.URL, len(prefixes)),
		Set:    &model.SetSpec{Hash: hash, Count: len(prefixes), Prefixes: prefixes},
	}
	d := e.pol.Decide(p, policy.State{})
	a := model.Action{ID: model.NewID(now), Kind: p.Kind, Target: p.Target, TTL: d.TTL, Reason: p.Reason, By: p.By, Created: now, Set: p.Set}
	var rec *model.Receipt
	var applyErr error
	switch d.Verdict {
	case model.VerdictAuto:
		r, err := e.enf.Apply(ctx, a)
		if err != nil {
			a.Status, applyErr = model.ActionFailed, err
			d.Reason += "; " + err.Error()
		} else {
			a.Status, rec = model.ActionApplied, &r
			rec.Set = &model.SetSpec{Hash: hash, Count: len(prefixes)}
		}
	case model.VerdictDryRun:
		a.Status = model.ActionDryRun
		rec = &model.Receipt{ActionID: a.ID, Kind: a.Kind, Target: a.Target, Applied: now, Expires: now.Add(a.TTL), Set: &model.SetSpec{Hash: hash, Count: len(prefixes)}}
	default:
		a.Status, applyErr = model.ActionDenied, errors.New(d.Reason)
	}
	saved := a
	saved.Set = &model.SetSpec{Hash: hash, Count: len(prefixes)}
	if err := e.store.SaveAction(ctx, saved, d.Reason, rec); err != nil {
		e.log.Error("save feed action", "err", err)
	}
	// The new version replaced the old one in the enforcer (one swap).
	if prev != nil && rec != nil && prev.Action.ID != a.ID {
		prev.Action.Status = model.ActionReverted
		_ = e.store.SaveAction(ctx, prev.Action, "replaced by version "+hash[:12], nil)
		e.publish(UpdateAction, prev.Action)
	}
	e.Metrics.Inc(fmt.Sprintf(`warden_actions_total{kind=%q,status=%q}`, a.Kind, a.Status))
	e.publish(UpdateAction, saved)
	e.publish(UpdateBansChanged, nil)
	e.log.Info("feed set", "feed", l.Name, "status", a.Status, "prefixes", len(prefixes), "hash", hash[:12], "ttl", a.TTL, "reason", d.Reason)
	return saved, applyErr
}

func (e *Engine) revertFeed(ctx context.Context, row *store.ActionRow, why string) {
	if err := e.enf.Revert(ctx, *row.Receipt); err != nil {
		e.log.Error("revert feed set", "feed", row.Action.Target, "err", err)
		return
	}
	row.Action.Status = model.ActionReverted
	if err := e.store.SaveAction(ctx, row.Action, why, nil); err != nil {
		e.log.Error("save feed action", "err", err)
	}
	e.publish(UpdateAction, row.Action)
	e.publish(UpdateBansChanged, nil)
	e.log.Info("feed set removed", "feed", row.Action.Target, "why", why)
}

// fillFeedReceipts loads the prefixes of active block_set receipts for
// reconcile; a receipt whose set is no longer stored is dropped (the next
// feed sync applies a fresh one).
func (e *Engine) fillFeedReceipts(ctx context.Context, rs []model.Receipt) []model.Receipt {
	out := rs[:0]
	for _, r := range rs {
		if r.Kind == model.ActBlockSet {
			if r.Set == nil {
				continue
			}
			ps, err := e.store.FeedSet(ctx, r.Target, r.Set.Hash)
			if err != nil {
				e.log.Warn("reconcile: feed set content missing", "feed", r.Target, "err", err)
				continue
			}
			set := *r.Set
			set.Prefixes = ps
			r.Set = &set
		}
		out = append(out, r)
	}
	return out
}

// pruneFeedSets drops stored set contents older than a week that no active
// block_set refers to.
func (e *Engine) pruneFeedSets(ctx context.Context, now time.Time) {
	rs, err := e.store.ActiveReceipts(ctx, now)
	if err != nil {
		return
	}
	keep := map[string]map[string]bool{}
	for _, r := range rs {
		if r.Kind == model.ActBlockSet && r.Set != nil {
			if keep[r.Target] == nil {
				keep[r.Target] = map[string]bool{}
			}
			keep[r.Target][r.Set.Hash] = true
		}
	}
	if n, err := e.store.PruneFeedSets(ctx, now.Add(-7*24*time.Hour), keep); err == nil && n > 0 {
		e.log.Info("pruned feed set versions", "count", n)
	}
}
