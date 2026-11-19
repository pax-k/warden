// Package baseline learns what normal looks like on this host, minute by
// minute, and signals when a point falls outside the expected range (P1).
// Its target is what per-IP rules miss: low-and-slow distributed password
// spraying, where many addresses each stay under the per-IP threshold and
// only the host-wide series move.
//
// Series, one point per closed minute (closed by event time, so a replay
// gives the same answers as the live daemon):
//
//   - host-wide, with signals: failed logins, distinct sources among them,
//     and HTTP 4xx (only when the 4xx share of requests is out of range too,
//     so a busy but normal hour does not fire);
//   - host-wide, kept without signals: requests in all and per service;
//   - per source address and per account (failed logins), with a short
//     history, bounded, and shed keys counted.
//
// Per account it also keeps a profile of the usual sources and login hours,
// and signals a login from a new source. It never proposes an action, and
// it starts in monitor mode: signals are recorded, nobody is paged and the
// analyst is not called until an operator sets mode: enforce.
package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("detector.baseline", func() module.Module { return &Detector{} })
	module.DeclareSends("detector.baseline", module.SendsNothing, "")
}

// Rule ids of the signals.
const (
	RuleAuthFail       = "baseline-host-auth-fail"
	RuleAuthSources    = "baseline-host-auth-fail-sources"
	RuleHTTP4xx        = "baseline-host-http-4xx"
	RuleSourceRate     = "baseline-source-rate"
	RuleAccountFails   = "baseline-account-fails"
	RuleAccountNewFrom = "baseline-account-new-source"
)

// Host-wide series names.
const (
	sAuthFail    = "auth_fail"
	sAuthSources = "auth_fail_sources"
	sHTTP4xx     = "http_4xx"
	sHTTP4xxPct  = "http_4xx_share" // percent of requests
	sRequests    = "requests"
	sServicePfx  = "requests:"
)

// Bounds that do not need to be configurable.
const (
	maxServices     = 32  // per-service request series
	keyHistory      = 120 // points (minutes) kept per source and per account
	keyWarm         = 60  // points before a source or account series can signal
	maxSources      = 16  // usual sources kept per account profile
	profileWarm     = 10  // logins before an account profile can signal
	sampleIDs       = 20  // event ids kept per series and minute for evidence
	saveEveryMinute = 10  // closed minutes between state saves
	maxGapMinutes   = 7 * 24 * 60
	maxAhead        = 2 * time.Minute // event times further ahead of the clock are not trusted
)

type config struct {
	Mode      string         `yaml:"mode"`      // monitor (default) | enforce
	Warmup    time.Duration  `yaml:"warmup"`    // history before host-wide signals
	History   time.Duration  `yaml:"history"`   // host-wide points kept
	K         float64        `yaml:"k"`         // range width, robust standard deviations
	MinValue  float64        `yaml:"min_value"` // points below this never signal
	MaxKeys   int            `yaml:"max_keys"`  // per-source and per-account series and profiles, each
	Severity  model.Severity `yaml:"severity"`
	Cooldown  time.Duration  `yaml:"cooldown"` // per series, between signals
	Forecast  string         `yaml:"forecaster"`
	StateName string         `yaml:"-"`
}

func defaults() config {
	return config{Mode: "monitor", Warmup: 6 * time.Hour, History: 24 * time.Hour, K: 4, MinValue: 5, MaxKeys: 10000,
		Severity: model.SevMedium, Cooldown: 10 * time.Minute, Forecast: "ewma"}
}

func (c *config) validate() error {
	switch {
	case c.Mode != "monitor" && c.Mode != "enforce":
		return fmt.Errorf("detector.baseline: mode is monitor or enforce, not %q", c.Mode)
	case c.Warmup < 30*time.Minute || c.History < c.Warmup || c.History > 7*24*time.Hour:
		return errors.New("detector.baseline: warmup is at least 30m, and history is between warmup and 7d")
	case c.K < 1 || c.K > 20:
		return errors.New("detector.baseline: k is between 1 and 20")
	case c.MinValue < 0:
		return errors.New("detector.baseline: min_value is 0 or more")
	case c.MaxKeys < 1 || c.MaxKeys > 1_000_000:
		return errors.New("detector.baseline: max_keys is between 1 and 1000000")
	case c.Cooldown < time.Minute:
		return errors.New("detector.baseline: cooldown is at least 1m")
	case c.Forecast != "ewma":
		return fmt.Errorf("detector.baseline: forecaster %q is not built in (ewma)", c.Forecast)
	}
	return nil
}

// series is one per-minute series, oldest point first.
type series struct {
	Points []float64 `json:"p"`
	fired  time.Time
}

func (s *series) push(v float64, cap int) {
	s.Points = append(s.Points, v)
	if over := len(s.Points) - cap; over > 0 {
		s.Points = append(s.Points[:0], s.Points[over:]...)
	}
}

// keySeries is a per-source or per-account series and its open minute.
type keySeries struct {
	series
	cur int
	ids []string
}

// profile is an account's usual sources and login hours (UTC).
type profile struct {
	Sources []string  `json:"sources"`
	Hours   uint32    `json:"hours"` // bit h: logins seen at hour h
	Logins  int       `json:"logins"`
	First   time.Time `json:"first"`
}

// open accumulates the current minute.
type open struct {
	authFail, req, req4xx int
	failSrc               map[netip.Addr]struct{}
	perService            map[string]int
	ids                   map[string][]string // host series -> sample event ids
}

func newOpen() open {
	return open{failSrc: map[netip.Addr]struct{}{}, perService: map[string]int{}, ids: map[string][]string{}}
}

// state is what survives a restart: the host-wide series (not the
// per-service ones) and the profiles. Per-source and per-account series are
// short-lived and start again.
type state struct {
	Minute   time.Time           `json:"minute"` // the last open minute (for the record)
	Host     map[string]*series  `json:"host"`
	Profiles map[string]*profile `json:"profiles"`
}

// Detector implements module.Detector, module.RuleLister and module.Runner.
type Detector struct {
	cfg   config
	fc    Forecaster
	deps  module.Deps
	log   *slog.Logger
	clock clock.Clock

	mu       sync.Mutex
	minute   time.Time // start of the open minute; zero before the first event
	cur      open
	host     map[string]*series
	sources  map[string]*keySeries
	accounts map[string]*keySeries
	profiles map[string]*profile
	closed   int // minutes closed since the last save
}

func (d *Detector) Provision(ctx context.Context, deps module.Deps, c module.Config) error {
	cfg := defaults()
	if c != nil {
		if err := c.Decode(&cfg); err != nil {
			return err
		}
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	cfg.StateName = "detector.baseline"
	if deps.Name != "" {
		cfg.StateName += ":" + deps.Name
	}
	d.cfg, d.deps, d.fc, d.clock = cfg, deps, EWMA{K: cfg.K}, deps.Clock
	if d.clock == nil {
		d.clock = clock.Real{}
	}
	d.log = deps.Log
	if d.log == nil {
		d.log = slog.Default()
	}
	d.cur = newOpen()
	d.host, d.sources, d.accounts, d.profiles = map[string]*series{}, map[string]*keySeries{}, map[string]*keySeries{}, map[string]*profile{}
	d.load(ctx)
	return nil
}

func (d *Detector) points(dur time.Duration) int { return int(dur / time.Minute) }

// Observe implements module.Detector.
func (d *Detector) Observe(e *model.Event) []model.Signal {
	d.mu.Lock()
	defer d.mu.Unlock()
	var sigs []model.Signal
	t := e.Time.UTC().Truncate(time.Minute)
	if e.Time.After(d.clock.Now().Add(maxAhead)) {
		// A timestamp from the future (clock skew, or a log line someone
		// shaped) must not move the minute ahead: the jump would fill the
		// history with quiet minutes, or reset it, and blind the baseline.
		// It counts in the open minute.
		d.deps.Add(`warden_detector_future_events_total{rule="baseline"}`, 1)
		if !d.minute.IsZero() {
			t = d.minute
		}
	}
	switch {
	case d.minute.IsZero():
		d.minute = t
	case t.After(d.minute):
		sigs = d.closeUntil(t)
	}
	// A late event (t before the open minute) counts in the open minute.
	switch e.Kind {
	case model.KindAuthFail, model.KindAuthInvalid:
		d.cur.authFail++
		d.sample(sAuthFail, e.ID)
		if e.SrcIP.IsValid() {
			d.cur.failSrc[e.SrcIP] = struct{}{}
		}
		if e.User != "" {
			d.countKey(d.accounts, e.User, e.ID)
		}
	case model.KindAuthOK:
		sigs = append(sigs, d.login(e)...)
	case model.KindHTTPRequest:
		d.cur.req++
		if st, err := strconv.Atoi(e.Fields[model.FieldStatus]); err == nil && st >= 400 && st < 500 {
			d.cur.req4xx++
			d.sample(sHTTP4xx, e.ID)
		}
		if svc := e.Source; svc != "" {
			if _, ok := d.cur.perService[svc]; ok || len(d.cur.perService) < maxServices {
				d.cur.perService[svc]++
			}
		}
	}
	if e.SrcIP.IsValid() && (e.Kind == model.KindAuthFail || e.Kind == model.KindAuthInvalid || e.Kind == model.KindHTTPRequest) {
		d.countKey(d.sources, e.SrcIP.String(), e.ID)
	}
	return sigs
}

func (d *Detector) sample(name, id string) {
	if id != "" && len(d.cur.ids[name]) < sampleIDs {
		d.cur.ids[name] = append(d.cur.ids[name], id)
	}
}

// countKey counts one event for a per-source or per-account series, or
// sheds it when the map is full.
func (d *Detector) countKey(m map[string]*keySeries, key, id string) {
	ks, ok := m[key]
	if !ok {
		if len(m) >= d.cfg.MaxKeys {
			d.deps.Add(`warden_detector_keys_shed_total{rule="baseline"}`, 1)
			return
		}
		ks = &keySeries{}
		m[key] = ks
	}
	ks.cur++
	if id != "" && len(ks.ids) < sampleIDs {
		ks.ids = append(ks.ids, id)
	}
}

// closeUntil closes the open minute and the quiet ones up to t (at most a
// history's worth: older quiet minutes would fall out of it anyway).
func (d *Detector) closeUntil(t time.Time) []model.Signal {
	gap := int(t.Sub(d.minute) / time.Minute)
	if gap > maxGapMinutes {
		// Days of silence: the history no longer describes the host.
		d.host, d.sources, d.accounts = map[string]*series{}, map[string]*keySeries{}, map[string]*keySeries{}
		d.cur, d.minute = newOpen(), t
		return nil
	}
	sigs := d.closeMinute(d.minute.Add(time.Minute), true)
	quiet := min(gap-1, d.points(d.cfg.History))
	for i := quiet; i > 0; i-- {
		d.cur = newOpen()
		d.closeMinute(t.Add(-time.Duration(i-1)*time.Minute), false) // a quiet minute never signals
	}
	if quiet > 0 && d.closed >= saveEveryMinute {
		d.save() // once for the whole quiet stretch
	}
	d.cur, d.minute = newOpen(), t
	return sigs
}

// closeMinute ends one minute: forecasts each series from its history,
// signals the points out of range, and appends them. save says whether this
// close may save the state (not while filling a quiet stretch).
func (d *Detector) closeMinute(end time.Time, save bool) []model.Signal {
	var sigs []model.Signal
	// The 4xx share only means something in a minute with requests; quiet
	// minutes are not points of it (one 404 alone would be 100%).
	share, shareOut := 0.0, (*float64)(nil)
	if d.cur.req > 0 {
		share = 100 * float64(d.cur.req4xx) / float64(d.cur.req)
		shareOut = d.out(sHTTP4xxPct, share, 0, end)
	}
	pts := map[string]float64{
		sAuthFail: float64(d.cur.authFail), sAuthSources: float64(len(d.cur.failSrc)),
		sHTTP4xx: float64(d.cur.req4xx), sRequests: float64(d.cur.req),
	}
	type check struct {
		name, rule, what string
		extra            bool // a second condition that must hold too
	}
	for _, c := range []check{
		{sAuthFail, RuleAuthFail, "failed logins", true},
		{sAuthSources, RuleAuthSources, "distinct sources of failed logins", true},
		{sHTTP4xx, RuleHTTP4xx, "HTTP 4xx responses (and their share of requests)", shareOut != nil},
	} {
		if hi := d.out(c.name, pts[c.name], d.cfg.MinValue, end); hi != nil && c.extra {
			s := d.host[c.name]
			s.fired = end
			ids := d.cur.ids[c.name]
			if c.name == sAuthSources {
				ids = d.cur.ids[sAuthFail]
			}
			sigs = append(sigs, model.Signal{ID: model.NewID(end), Time: end, RuleID: c.rule, Severity: d.cfg.Severity,
				Key: "host:" + c.name, EventIDs: slices.Clone(ids),
				Summary: fmt.Sprintf("%s: %.0f in the minute to %s UTC, expected at most %.0f (baseline of the last %s)",
					c.what, pts[c.name], end.Format("15:04"), *hi, time.Duration(len(s.Points))*time.Minute),
				Labels: &model.Labels{Confidence: 1}})
		}
	}
	hostCap := d.points(d.cfg.History)
	for name, v := range pts {
		d.hostSeries(name).push(v, hostCap)
	}
	if d.cur.req > 0 {
		d.hostSeries(sHTTP4xxPct).push(share, hostCap)
	}
	services := 0
	for name := range d.host {
		if strings.HasPrefix(name, sServicePfx) {
			services++
		}
	}
	for svc, n := range d.cur.perService {
		if _, ok := d.host[sServicePfx+svc]; ok || services < maxServices {
			if !ok {
				services++
			}
			d.hostSeries(sServicePfx+svc).push(float64(n), hostCap)
		}
	}
	for name, s := range d.host { // services quiet this minute get a zero
		if svc, ok := strings.CutPrefix(name, sServicePfx); ok {
			if _, busy := d.cur.perService[svc]; !busy {
				s.push(0, hostCap)
			}
		}
	}
	sigs = append(sigs, d.closeKeys(d.sources, RuleSourceRate, "src_ip:", "events from this source", end)...)
	sigs = append(sigs, d.closeKeys(d.accounts, RuleAccountFails, "user:", "failed logins for this account", end)...)
	if d.closed++; save && d.closed >= saveEveryMinute {
		d.save()
	}
	return sigs
}

func (d *Detector) hostSeries(name string) *series {
	s, ok := d.host[name]
	if !ok {
		s = &series{}
		d.host[name] = s
	}
	return s
}

// out returns the top of the expected range when v is above it on a warm
// series that is out of its cooldown, or nil.
func (d *Detector) out(name string, v, floor float64, now time.Time) *float64 {
	s := d.host[name]
	if s == nil || len(s.Points) < d.points(d.cfg.Warmup) || v < floor || now.Sub(s.fired) < d.cfg.Cooldown {
		return nil
	}
	return d.above(s.Points, v)
}

func (d *Detector) above(points []float64, v float64) *float64 {
	_, hi, err := d.fc.Forecast(context.Background(), points, 1)
	if err != nil || v <= hi[0] {
		return nil
	}
	return &hi[0]
}

// closeKeys closes the open minute of each per-source or per-account
// series. A series with nothing in its whole history is dropped.
func (d *Detector) closeKeys(m map[string]*keySeries, rule, keyPrefix, what string, end time.Time) []model.Signal {
	var sigs []model.Signal
	for k, ks := range m {
		v := float64(ks.cur)
		if len(ks.Points) >= keyWarm && v >= d.cfg.MinValue && end.Sub(ks.fired) >= d.cfg.Cooldown {
			if hi := d.above(ks.Points, v); hi != nil {
				ks.fired = end
				sigs = append(sigs, model.Signal{ID: model.NewID(end), Time: end, RuleID: rule, Severity: model.SevLow,
					Key: keyPrefix + k, EventIDs: slices.Clone(ks.ids), Labels: &model.Labels{Confidence: 1},
					Summary: fmt.Sprintf("%s: %.0f in the minute to %s UTC, expected at most %.0f", what, v, end.Format("15:04"), *hi)})
			}
		}
		ks.push(v, keyHistory)
		ks.cur, ks.ids = 0, nil
		if slices.Max(ks.Points) == 0 && len(ks.Points) >= keyHistory {
			delete(m, k)
		}
	}
	return sigs
}

// login checks a successful login against the account's profile, then
// learns from it.
func (d *Detector) login(e *model.Event) []model.Signal {
	if e.User == "" || !e.SrcIP.IsValid() {
		return nil
	}
	p, ok := d.profiles[e.User]
	if !ok {
		if len(d.profiles) >= d.cfg.MaxKeys {
			d.deps.Add(`warden_detector_keys_shed_total{rule="baseline"}`, 1)
			return nil
		}
		p = &profile{First: e.Time.UTC()}
		d.profiles[e.User] = p
	}
	src, hour := e.SrcIP.String(), uint(e.Time.UTC().Hour())
	newSrc, oddHour := !slices.Contains(p.Sources, src), p.Hours&(1<<hour) == 0
	var sigs []model.Signal
	if newSrc && p.Logins >= profileWarm && e.Time.Sub(p.First) >= d.cfg.Warmup {
		sev, why := model.SevLow, "a source it has not logged in from"
		if oddHour {
			sev, why = model.SevMedium, "a source it has not logged in from, at an hour it does not usually log in"
		}
		sigs = append(sigs, model.Signal{ID: model.NewID(e.Time), Time: e.Time, RuleID: RuleAccountNewFrom, Severity: sev,
			Key: "src_ip:" + src, EventIDs: []string{e.ID}, Labels: &model.Labels{Confidence: 1},
			Summary: fmt.Sprintf("login to an account from %s (%d earlier logins from %d sources)", why, p.Logins, len(p.Sources))})
	}
	if newSrc {
		p.Sources = append(p.Sources, src)
		if len(p.Sources) > maxSources {
			p.Sources = p.Sources[1:]
		}
	}
	p.Hours |= 1 << hour
	p.Logins++
	return sigs
}

// Run saves the state when the daemon stops.
func (d *Detector) Run(ctx context.Context) error {
	<-ctx.Done()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.save()
	return nil
}

// save stores the host-wide series and the profiles (caller holds d.mu).
func (d *Detector) save() {
	d.closed = 0
	if d.deps.State == nil {
		return
	}
	// Only the series that signal are kept: the per-service request series
	// are cheap to learn again and would make the state many times larger.
	keep := make(map[string]*series, 6)
	for name, s := range d.host {
		if !strings.HasPrefix(name, sServicePfx) {
			keep[name] = s
		}
	}
	b, err := json.Marshal(state{Minute: d.minute, Host: keep, Profiles: d.profiles})
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = d.deps.State.SetState(ctx, d.cfg.StateName, string(b))
		cancel()
	}
	if err != nil {
		d.deps.Add(`warden_detector_state_errors_total{rule="baseline"}`, 1)
		d.log.Warn("baseline: saving state failed; a restart starts the warm-up again", "err", err)
	}
}

// load restores a saved state, if any.
func (d *Detector) load(ctx context.Context) {
	if d.deps.State == nil {
		return
	}
	v, ok, err := d.deps.State.GetState(ctx, d.cfg.StateName)
	if err != nil || !ok {
		if err != nil {
			d.deps.Add(`warden_detector_state_errors_total{rule="baseline"}`, 1)
			d.log.Warn("baseline: loading state failed; warming up again", "err", err)
		}
		return
	}
	var st state
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		d.deps.Add(`warden_detector_state_errors_total{rule="baseline"}`, 1)
		d.log.Warn("baseline: saved state unreadable; warming up again", "err", err)
		return
	}
	hostCap := d.points(d.cfg.History)
	for name, s := range st.Host {
		if s == nil || len(d.host) >= maxServices+8 {
			continue
		}
		for i, p := range s.Points {
			if math.IsNaN(p) || math.IsInf(p, 0) || p < 0 {
				s.Points[i] = 0
			}
		}
		if len(s.Points) > hostCap {
			s.Points = s.Points[len(s.Points)-hostCap:]
		}
		d.host[name] = s
	}
	for u, p := range st.Profiles {
		if p != nil && len(d.profiles) < d.cfg.MaxKeys {
			if len(p.Sources) > maxSources {
				p.Sources = p.Sources[len(p.Sources)-maxSources:]
			}
			d.profiles[u] = p
		}
	}
	// The open minute is not restored: the minutes the daemon was down were
	// not watched, and filling them with zeros would teach the series a
	// quiet that never happened. The next event starts a new minute.
}

// Rules implements module.RuleLister.
func (d *Detector) Rules() []module.RuleInfo {
	w := d.cfg.Warmup.String()
	out := []module.RuleInfo{
		{ID: RuleAuthFail, Severity: d.cfg.Severity, Description: "Host-wide failed logins above this host's usual range (distributed spraying)", Summary: "failed logins per minute above the forecast range, after " + w + " of warm-up"},
		{ID: RuleAuthSources, Severity: d.cfg.Severity, Description: "More distinct sources of failed logins than usual", Summary: "distinct failing sources per minute above the forecast range, after " + w + " of warm-up"},
		{ID: RuleHTTP4xx, Severity: d.cfg.Severity, Description: "HTTP 4xx above the usual count and share of requests", Summary: "4xx per minute and 4xx share both above their ranges, after " + w + " of warm-up"},
		{ID: RuleSourceRate, Severity: model.SevLow, Description: "A source busier than its own recent minutes", Summary: "events per minute from one source above its 2h range"},
		{ID: RuleAccountFails, Severity: model.SevLow, Description: "An account failing more than its own recent minutes", Summary: "failed logins per minute for one account above its 2h range"},
		{ID: RuleAccountNewFrom, Severity: model.SevLow, Description: "Login from a source the account has not used (medium at an unusual hour)", Summary: "after 10 logins and " + w},
	}
	for i := range out {
		out[i].Detector, out[i].Mode = "detector.baseline", d.cfg.Mode
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

var (
	_ module.Detector   = (*Detector)(nil)
	_ module.RuleLister = (*Detector)(nil)
	_ module.Runner     = (*Detector)(nil)
)
