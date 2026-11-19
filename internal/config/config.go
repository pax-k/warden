// Package config loads and validates warden.yaml.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/policy"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// ModuleSpec is one module instance.
type ModuleSpec struct {
	Name   string    `yaml:"name"`
	Module string    `yaml:"module"`
	Tag    string    `yaml:"tag"`    // sources: parser routing hint
	Config yaml.Node `yaml:"config"` // module-specific
}

// Cfg returns the module's config block (or an empty one).
func (s *ModuleSpec) Cfg() module.Config {
	if s.Config.Kind == 0 {
		return module.EmptyConfig{}
	}
	return &s.Config
}

// DisplayName is Name, falling back to Module.
func (s *ModuleSpec) DisplayName() string {
	if s.Name != "" {
		return s.Name
	}
	return s.Module
}

type Enforcer struct {
	Socket      string       `yaml:"socket"`
	SocketGroup string       `yaml:"socket_group"`
	AllowedUIDs []uint32     `yaml:"allowed_uids"`
	Actuators   []ModuleSpec `yaml:"actuators"`
	// Embedded runs the enforcer inside the daemon process (development only).
	Embedded bool `yaml:"embedded"`
	// OnUnreachable is what happens to automatic actions when the enforcer
	// can't be reached: "queue" (default) retries them until it answers or
	// QueueTimeout passes; "drop" fails them at once. Both alert.
	OnUnreachable string        `yaml:"on_unreachable"`
	QueueSize     int           `yaml:"queue_size"`
	QueueTimeout  time.Duration `yaml:"queue_timeout"`
	// Feeds caps feed sets (ADR 0007). Read by the enforcer process from its
	// own config; zero fields take the defaults (8 sets, 100k prefixes per
	// set, 200k in all).
	Feeds FeedCaps `yaml:"feeds"`
}

// FeedCaps bound what feed sets the enforcer accepts.
type FeedCaps struct {
	MaxSets           int `yaml:"max_sets"`
	MaxPrefixesPerSet int `yaml:"max_prefixes_per_set"`
	MaxPrefixes       int `yaml:"max_prefixes"`
}

// Store configures event storage alarms.
type Store struct {
	// DropAlert raises an alert when at least this many events were dropped
	// (store or source queues full) within DropWindow. 0 disables.
	DropAlert  int           `yaml:"drop_alert"`
	DropWindow time.Duration `yaml:"drop_window"`
	// Retention prunes history older than a window per table. Every window
	// is 0 by default: keep everything. Raw events use pipeline.retention.
	Retention StoreRetention `yaml:"retention"`
	// WarnBytes makes the store health item warn once the database and its
	// WAL pass this size. 0, the default, never warns on size.
	WarnBytes int64 `yaml:"warn_bytes"`
}

// StoreRetention is store.retention. Rows an active ban, a pending approval
// or an operator label depends on are kept whatever the window.
type StoreRetention struct {
	Incidents time.Duration `yaml:"incidents"` // closed incidents
	Actions   time.Duration `yaml:"actions"`   // finished actions (expired, reverted, denied, ...)
	Findings  time.Duration `yaml:"findings"`  // audit runs; the two latest are always kept
	Chat      time.Duration `yaml:"chat"`      // conversations, by last message
	Drafts    time.Duration `yaml:"drafts"`    // rejected and retired rule drafts
	Decisions time.Duration `yaml:"decisions"` // decision-log rows without a label; labels are kept
}

type Pipeline struct {
	QueueSize int           `yaml:"queue_size"`
	Retention time.Duration `yaml:"retention"`
	// IncidentRetention and ActionRetention are the older names of
	// store.retention.incidents and store.retention.actions, kept as
	// aliases for one release (v0.4).
	IncidentRetention time.Duration `yaml:"incident_retention"`
	ActionRetention   time.Duration `yaml:"action_retention"`
}

// LLM is llm: in the config.
type LLM struct {
	// DailyTokens caps the tokens all model calls use together per UTC day,
	// on top of each consumer's own limit (analyst.daily_budget calls,
	// chat.daily_token_budget). 0, the default, sets no shared cap.
	DailyTokens int `yaml:"daily_tokens"`
}

type Correlation struct {
	Window time.Duration `yaml:"window"`
}

type Analyst struct {
	ModuleSpec    `yaml:",inline"`
	Enabled       bool           `yaml:"enabled"`
	MinSeverity   model.Severity `yaml:"min_severity"`
	MaxConcurrent int            `yaml:"max_concurrent"`
	DailyBudget   int            `yaml:"daily_budget"` // max analyst calls per day
	Timeout       time.Duration  `yaml:"timeout"`
}

// Scorer configures the typed scorer (J1, scorer.jev). Off by default. In
// J1 it runs in shadow mode only: its answers are recorded in the decision
// log and shown next to the incident, and change nothing else.
type Scorer struct {
	ModuleSpec  `yaml:",inline"`
	Enabled     bool           `yaml:"enabled"`
	MinSeverity model.Severity `yaml:"min_severity"` // default low: cheaper than the analyst
	DailyBudget int            `yaml:"daily_budget"` // max calls per UTC day (default 5000)
	Timeout     time.Duration  `yaml:"timeout"`      // per call, retries included (default 5s)
	// Shadow (the default) records the answers and changes nothing. false
	// turns on the cascade (J3): the analyst is skipped when the scores are
	// confident above the thresholds file's act cutoff and agree with the
	// rules, and urgency may bring a notification forward.
	Shadow *bool `yaml:"shadow"`
	// Thresholds is the file `warden eval` wrote; required when shadow is
	// false.
	Thresholds string `yaml:"thresholds"`
}

type Audit struct {
	Every     time.Duration `yaml:"every"`
	Summarize bool          `yaml:"summarize"` // use the analyst for a summary
}

type Reporting struct {
	AlertMinSeverity model.Severity `yaml:"alert_min_severity"`
	DigestEvery      time.Duration  `yaml:"digest_every"`
}

type Metrics struct {
	Listen string `yaml:"listen"` // e.g. 127.0.0.1:9477; empty disables
}

// Chat configures the dashboard's chat agent (optional, off by default). It
// can read warden's state and create proposals; it can never act on its own.
type Chat struct {
	ModuleSpec `yaml:",inline"`
	Enabled    bool `yaml:"enabled"`
	// DailyTokenBudget caps input+output tokens per UTC day. Unset or 0 means
	// the default (2,000,000); a negative value means no cap.
	DailyTokenBudget int `yaml:"daily_token_budget"`
	// MaxTurns bounds model calls per operator message.
	MaxTurns int `yaml:"max_turns"`
	// Timeout bounds one operator message end to end.
	Timeout time.Duration `yaml:"timeout"`
}

// Agent levels (ADR 0010).
const (
	AgentOff       = "off"       // no agent jobs; the analyst and chat work as configured
	AgentAssist    = "assist"    // the same as off today: the analyst and chat, no jobs
	AgentProactive = "proactive" // jobs run and fill the inbox; Investigate replaces the analyst
)

// Agent is agent: in the config (A1a). The agent runs jobs on a chat
// provider (module: chat.anthropic or chat.openaicompat).
type Agent struct {
	ModuleSpec `yaml:",inline"`
	// Level is off (the default), assist or proactive. warden init writes
	// proactive when it sets up a provider, the same rule as the analyst.
	Level string `yaml:"level"`
	// Paused stops every job; chat keeps working. warden ctl agent pause
	// sets it at run time.
	Paused bool `yaml:"paused"`
	// DailyTokenBudget caps the agent's own tokens per UTC day, shared by
	// its jobs; 0 leaves only llm.daily_tokens.
	DailyTokenBudget int `yaml:"daily_token_budget"`
	MaxConcurrent    int `yaml:"max_concurrent"` // default 2
	MaxTurns         int `yaml:"max_turns"`      // per run, default 8, at most 32
	// UrgentPerDay caps the urgent items that reach the notifiers each UTC
	// day (default 5); past it they stay urgent in the inbox only.
	UrgentPerDay int `yaml:"urgent_per_day"`
	// MaxWatches caps the agent's open watches (default 10, within the
	// daemon's 20 watches in all). Agent watches expire after 7 days by
	// default, 30 at most.
	MaxWatches  int           `yaml:"max_watches"`
	Timeout     time.Duration `yaml:"timeout"` // per run, default 3m
	Investigate struct {
		// MinSeverity is the floor for the Investigate job; unset, it
		// follows analyst.min_severity.
		MinSeverity *model.Severity `yaml:"min_severity"`
	} `yaml:"investigate"`
}

// Proactive reports whether agent jobs run.
func (a Agent) Proactive() bool { return a.Level == AgentProactive }

// Web configures the dashboard listener.
type Web struct {
	Listen string `yaml:"listen"` // e.g. 127.0.0.1:9478; empty disables
	// TokenEnv names the environment variable holding the login token.
	TokenEnv string `yaml:"token_env"`
	// AllowRemote permits a non-loopback listen address (use only behind a
	// TLS-terminating reverse proxy).
	AllowRemote bool `yaml:"allow_remote"`
	// Hosts are extra Host header values to accept (reverse-proxy names).
	Hosts []string `yaml:"hosts"`
	// GeoIPDB is an optional MaxMind-format (.mmdb) database used to show
	// where source addresses are. A City-level database also enables the map.
	GeoIPDB string `yaml:"geoip_db"`
}

// DefaultWebTokenEnv is the variable web.token_env names by default.
const DefaultWebTokenEnv = "WARDEN_WEB_TOKEN"

// Rules configures rule packs.
type Rules struct {
	// Dirs hold the operator's rule packs (*.yaml), e.g. /etc/warden/rules.d.
	// Packs here may declare mode: enforce; otherwise they start in monitor.
	Dirs []string `yaml:"dirs"`
	// OnError is what a pack that fails to load does at startup: "keep"
	// (default: log, alert, load the others) or "fail" (refuse to start).
	// Reloads always keep the running set on error.
	OnError string `yaml:"on_error"`
}

// Config is the whole file.
type Config struct {
	// Profiles are merged under this file, after the base profile (see
	// merge.go). Only warden.yaml may name them.
	Profiles []string `yaml:"profiles"`
	// Layers names the files and profiles this config was merged from, in
	// order (Load sets it; the dashboard shows it). Not read from YAML.
	Layers      []string      `yaml:"-"`
	Host        string        `yaml:"host"`
	DataDir     string        `yaml:"data_dir"`
	CtlSocket   string        `yaml:"ctl_socket"`
	LogLevel    string        `yaml:"log_level"`
	Pipeline    Pipeline      `yaml:"pipeline"`
	Sources     []ModuleSpec  `yaml:"sources"`
	Parsers     []ModuleSpec  `yaml:"parsers"`
	Enrichers   []ModuleSpec  `yaml:"enrichers"`
	Detectors   []ModuleSpec  `yaml:"detectors"`
	Rules       Rules         `yaml:"rules"`
	Store       Store         `yaml:"store"`
	Correlation Correlation   `yaml:"correlation"`
	Policy      policy.Config `yaml:"policy"`
	Enforcer    Enforcer      `yaml:"enforcer"`
	Analyst     Analyst       `yaml:"analyst"`
	Scorer      Scorer        `yaml:"scorer"`
	Auditors    []ModuleSpec  `yaml:"auditors"`
	Audit       Audit         `yaml:"audit"`
	Notifiers   []ModuleSpec  `yaml:"notifiers"`
	// Exporters ship incidents, actions and audit findings to a SIEM as OCSF
	// (exporter.http, exporter.syslog, exporter.otlp).
	Exporters []ModuleSpec `yaml:"exporters"`
	Reporting Reporting    `yaml:"reporting"`
	Metrics   Metrics      `yaml:"metrics"`
	Web       Web          `yaml:"web"`
	Chat      Chat         `yaml:"chat"`
	// Agent is the proactive agent (ADR 0010); off by default.
	Agent Agent `yaml:"agent"`
	// LLM holds limits shared by every model consumer (analyst, chat, and
	// later the agent and the scorer).
	LLM LLM `yaml:"llm"`
	// TrustedProxies are the reverse proxies or CDN edges in front of this
	// host (CIDRs, or "cdn:<provider>" / "waf:<provider>" from
	// enricher.cdncheck). v0.3 uses it only to silence the "behind a CDN"
	// health warning; R9 (v0.7) will take the client address from their
	// forwarding headers.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// Integrations is the API for other systems with scoped keys (ADR 0008).
	Integrations Integrations `yaml:"integrations"`
	// Scan is YARA file scanning by warden-scan.service (I7a); off while
	// Roots is empty.
	Scan Scan `yaml:"scan"`
	// Hub pulls the bans other hosts' operators approved, as ask proposals
	// (W2, ADR 0013). Off while URL is empty.
	Hub Hub `yaml:"hub"`
}

// Hub is the pull side of warden-hub. The push side is an exporter.http
// aimed at /hub/v1/ingest.
type Hub struct {
	URL       string        `yaml:"url"`        // the hub's base URL, e.g. https://hub.example:9480; empty = off
	TokenEnv  string        `yaml:"token_env"`  // the variable with this host's key (bans:read); default WARDEN_HUB_KEY
	PullEvery time.Duration `yaml:"pull_every"` // default 1m, at least 10s
	CAFile    string        `yaml:"ca_file"`    // pins the hub's CA (a hub with its own certificate)
}

// Scan configures `warden scan`, the one-shot YARA job (ADR 0006). The job
// and the daemon read the same block: the job walks the roots, the daemon
// accepts hits only for files under them.
type Scan struct {
	// Roots are the directories to scan (webroots, upload dirs, /tmp,
	// /dev/shm, cron and systemd unit dirs). Empty: scanning is off.
	Roots []string `yaml:"roots"`
	// User is the job's user (default warden-scan). On the ctl socket the
	// daemon lets it send scan results and nothing else.
	User string `yaml:"user"`
	// MaxFileSize skips larger files (bytes, default 8 MiB).
	MaxFileSize int64 `yaml:"max_file_size"`
	// FileTimeout bounds one file's match (default 10s).
	FileTimeout time.Duration `yaml:"file_timeout"`
	// Budget bounds one run; what it does not reach waits for the next
	// run (default 1h).
	Budget time.Duration `yaml:"budget"`
	// Cache is the job's mtime + hash cache (default
	// /var/lib/warden-scan/cache.json, the unit's StateDirectory).
	Cache string `yaml:"cache"`
	// CleanRoots are known-clean copies (a pristine CMS release, a
	// reviewed snapshot of the site) a new YARA pack is backtested on
	// (I7b): their hits are counted as false positives, never findings.
	// Empty: the backtest uses only files unchanged since the last run.
	CleanRoots []string `yaml:"clean_roots"`
	// YR is the YARA-X binary for packs whose yara section says engine: yr
	// (I7c). Off while empty: those packs are listed as not run.
	YR ScanYR `yaml:"yr"`
}

var sha256RE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// ScanYR pins the yr binary: the job hashes it and runs it only when the
// sha256 matches. yr needs executable memory, so warden-scan.service needs
// a drop-in with MemoryDenyWriteExecute=no (docs/install.md).
type ScanYR struct {
	Path   string `yaml:"path"`   // absolute, e.g. /usr/local/lib/warden/yr
	SHA256 string `yaml:"sha256"` // of the binary itself, 64 hex digits
}

// Enabled reports whether any root is configured.
func (s Scan) Enabled() bool { return len(s.Roots) > 0 }

// PacksDir holds the packs warden writes itself: approved YARA drafts
// (I8c), one pack per rule, in monitor until promoted.
func (c *Config) PacksDir() string { return filepath.Join(c.DataDir, "packs.d") }

// PackDirs are the rule pack directories the daemon and warden scan load:
// rules.dirs, then PacksDir.
func (c *Config) PackDirs() []string {
	return append(append([]string{}, c.Rules.Dirs...), c.PacksDir())
}

// Integrations configures the integration listener (off when Listen is
// empty). Off loopback it needs TLS: keys travel in headers.
type Integrations struct {
	Listen  string `yaml:"listen"`
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
}

// Load reads, defaults and validates a config file, with the profiles it
// names and the fragments in conf.d next to it (see merge.go).
func Load(path string) (*Config, error) {
	layers, err := Layers(path)
	if err != nil {
		return nil, err
	}
	return ParseLayers(layers)
}

// ParseLayers merges layers in order, then decodes, defaults and validates
// the result. One layer is parsed as it is.
func ParseLayers(layers []Layer) (*Config, error) {
	var (
		c   *Config
		err error
	)
	if len(layers) == 1 {
		c, err = Parse(layers[0].Data)
	} else {
		m, merr := Merge(layers)
		if merr != nil {
			return nil, fmt.Errorf("config: %w", merr)
		}
		c, err = parseNode(m.Root)
	}
	if err != nil {
		return nil, err
	}
	for _, l := range layers {
		c.Layers = append(c.Layers, l.Source)
	}
	return c, nil
}

// Parse decodes, defaults and validates config bytes.
func Parse(b []byte) (*Config, error) {
	c := newConfig()
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c.finish()
}

func parseNode(n *yaml.Node) (*Config, error) {
	c := newConfig()
	if err := n.Decode(c); err != nil {
		return nil, fmt.Errorf("config (merged): %w", err)
	}
	return c.finish()
}

// newConfig presets the fields whose zero value is a meaningful setting
// (severity "info" is 0) before decoding, so an explicit value always wins.
func newConfig() *Config {
	return &Config{
		Analyst:   Analyst{MinSeverity: model.SevHigh},
		Scorer:    Scorer{MinSeverity: model.SevLow},
		Reporting: Reporting{AlertMinSeverity: model.SevHigh},
		Store:     Store{DropAlert: 100},
	}
}

func (c *Config) finish() (*Config, error) {
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) applyDefaults() {
	if c.Host == "" {
		c.Host, _ = os.Hostname()
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/warden"
	}
	if c.Hub.TokenEnv == "" {
		c.Hub.TokenEnv = "WARDEN_HUB_KEY"
	}
	if c.Hub.PullEvery == 0 {
		c.Hub.PullEvery = time.Minute
	}
	if c.CtlSocket == "" {
		c.CtlSocket = "/run/wardend/ctl.sock"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.Pipeline.QueueSize == 0 {
		c.Pipeline.QueueSize = 10000
	}
	if c.Scan.User == "" {
		c.Scan.User = "warden-scan"
	}
	if c.Scan.MaxFileSize == 0 {
		c.Scan.MaxFileSize = 8 << 20
	}
	if c.Scan.FileTimeout == 0 {
		c.Scan.FileTimeout = 10 * time.Second
	}
	if c.Scan.Budget == 0 {
		c.Scan.Budget = time.Hour
	}
	if c.Scan.Cache == "" {
		c.Scan.Cache = "/var/lib/warden-scan/cache.json"
	}
	if c.Pipeline.Retention == 0 {
		c.Pipeline.Retention = 7 * 24 * time.Hour
	}
	if c.Correlation.Window == 0 {
		c.Correlation.Window = time.Hour
	}
	if c.Enforcer.Socket == "" {
		c.Enforcer.Socket = "/run/warden/enforcer.sock"
	}
	if c.Enforcer.OnUnreachable == "" {
		c.Enforcer.OnUnreachable = "queue"
	}
	if c.Enforcer.QueueSize == 0 {
		c.Enforcer.QueueSize = 100
	}
	if c.Enforcer.QueueTimeout == 0 {
		c.Enforcer.QueueTimeout = 15 * time.Minute
	}
	if c.Rules.OnError == "" {
		c.Rules.OnError = "keep"
	}
	if c.Store.DropWindow == 0 {
		c.Store.DropWindow = 5 * time.Minute
	}
	if c.Store.Retention.Incidents == 0 {
		c.Store.Retention.Incidents = c.Pipeline.IncidentRetention
	}
	if c.Store.Retention.Actions == 0 {
		c.Store.Retention.Actions = c.Pipeline.ActionRetention
	}
	if c.Analyst.MaxConcurrent == 0 {
		c.Analyst.MaxConcurrent = 2
	}
	if c.Analyst.DailyBudget == 0 {
		c.Analyst.DailyBudget = 100
	}
	if c.Scorer.DailyBudget == 0 {
		c.Scorer.DailyBudget = 5000
	}
	if c.Scorer.Timeout == 0 {
		c.Scorer.Timeout = 5 * time.Second
	}
	if c.Scorer.Shadow == nil {
		on := true
		c.Scorer.Shadow = &on
	}
	if c.Analyst.Timeout == 0 {
		c.Analyst.Timeout = 2 * time.Minute
	}
	if c.Audit.Every == 0 {
		c.Audit.Every = 24 * time.Hour
	}
	if c.Reporting.DigestEvery == 0 {
		c.Reporting.DigestEvery = 24 * time.Hour
	}
	if c.Chat.DailyTokenBudget == 0 {
		c.Chat.DailyTokenBudget = 2_000_000
	}
	if c.Chat.MaxTurns <= 0 {
		c.Chat.MaxTurns = 12
	}
	if c.Agent.Level == "" {
		c.Agent.Level = AgentOff
	}
	if c.Agent.Module == "" {
		c.Agent.Module = "chat.anthropic"
	}
	if c.Agent.MaxConcurrent <= 0 {
		c.Agent.MaxConcurrent = 2
	}
	if c.Agent.MaxTurns == 0 {
		c.Agent.MaxTurns = 8
	}
	if c.Agent.UrgentPerDay == 0 {
		c.Agent.UrgentPerDay = 5
	}
	if c.Agent.MaxWatches == 0 {
		c.Agent.MaxWatches = 10
	}
	if c.Agent.Timeout <= 0 {
		c.Agent.Timeout = 3 * time.Minute
	}
	if c.Agent.Investigate.MinSeverity == nil {
		sev := c.Analyst.MinSeverity
		c.Agent.Investigate.MinSeverity = &sev
	}
	if c.Chat.Timeout <= 0 {
		c.Chat.Timeout = 5 * time.Minute
	}
	if c.Web.TokenEnv == "" {
		c.Web.TokenEnv = DefaultWebTokenEnv
	}
	c.Policy.ApplyDefaults()
}

// Validate checks module IDs exist and policy parses.
func (c *Config) Validate() error {
	var errs []error
	if a, b := c.Pipeline.IncidentRetention, c.Store.Retention.Incidents; a != 0 && a != b {
		errs = append(errs, fmt.Errorf("pipeline.incident_retention (%s) and store.retention.incidents (%s) disagree; keep store.retention.incidents", a, b))
	}
	if a, b := c.Pipeline.ActionRetention, c.Store.Retention.Actions; a != 0 && a != b {
		errs = append(errs, fmt.Errorf("pipeline.action_retention (%s) and store.retention.actions (%s) disagree; keep store.retention.actions", a, b))
	}
	r := c.Store.Retention
	for _, w := range []struct {
		key string
		d   time.Duration
	}{{"incidents", r.Incidents}, {"actions", r.Actions}, {"findings", r.Findings}, {"chat", r.Chat}, {"drafts", r.Drafts}, {"decisions", r.Decisions}} {
		if w.d < 0 {
			errs = append(errs, fmt.Errorf("store.retention.%s: must be 0 (keep everything) or a positive duration", w.key))
		} else if w.d > 0 && w.d < time.Hour {
			errs = append(errs, fmt.Errorf("store.retention.%s: %s is shorter than an hour; use 0 to keep everything", w.key, w.d))
		}
	}
	if c.LLM.DailyTokens < 0 {
		errs = append(errs, errors.New("llm.daily_tokens: must be 0 (no shared cap) or a positive number of tokens"))
	}
	if c.Store.WarnBytes < 0 {
		errs = append(errs, errors.New("store.warn_bytes: must be 0 (off) or a size in bytes"))
	}
	for i, r := range c.Scan.Roots {
		if !filepath.IsAbs(r) || filepath.Clean(r) != r || r == "/" {
			errs = append(errs, fmt.Errorf("scan.roots[%d]: %q must be an absolute, clean path other than /", i, r))
		}
	}
	for i, r := range c.Scan.CleanRoots {
		switch {
		case !filepath.IsAbs(r) || filepath.Clean(r) != r || r == "/":
			errs = append(errs, fmt.Errorf("scan.clean_roots[%d]: %q must be an absolute, clean path other than /", i, r))
		case slices.ContainsFunc(c.Scan.Roots, func(s string) bool { return r == s || strings.HasPrefix(r, s+"/") || strings.HasPrefix(s, r+"/") }):
			errs = append(errs, fmt.Errorf("scan.clean_roots[%d]: %q overlaps scan.roots: a clean copy lives outside what is scanned for findings", i, r))
		}
	}
	switch {
	case (c.Scan.YR.Path == "") != (c.Scan.YR.SHA256 == ""):
		errs = append(errs, errors.New("scan.yr: set both path and sha256, or neither"))
	case c.Scan.YR.Path != "" && (!filepath.IsAbs(c.Scan.YR.Path) || filepath.Clean(c.Scan.YR.Path) != c.Scan.YR.Path):
		errs = append(errs, fmt.Errorf("scan.yr.path: %q must be an absolute, clean path", c.Scan.YR.Path))
	case c.Scan.YR.SHA256 != "" && !sha256RE.MatchString(c.Scan.YR.SHA256):
		errs = append(errs, errors.New("scan.yr.sha256: 64 hex digits, the sha256 of the binary"))
	}
	switch {
	case c.Scan.User == "root" || c.Scan.User == "warden":
		errs = append(errs, fmt.Errorf("scan.user: %q would limit that user's ctl access to scan results; use a user of its own (warden-scan)", c.Scan.User))
	case c.Scan.MaxFileSize < 0 || c.Scan.MaxFileSize > 256<<20:
		errs = append(errs, errors.New("scan.max_file_size: up to 256 MiB"))
	case c.Scan.FileTimeout < 0 || c.Scan.Budget < 0:
		errs = append(errs, errors.New("scan.file_timeout and scan.budget: must be positive durations"))
	}
	check := func(section string, specs []ModuleSpec) {
		seen := map[string]bool{}
		for i := range specs {
			s := &specs[i]
			if s.Module == "" {
				errs = append(errs, fmt.Errorf("%s[%d]: module is required", section, i))
				continue
			}
			if _, err := module.New(s.Module); err != nil {
				errs = append(errs, fmt.Errorf("%s[%d]: %w", section, i, err))
			}
			if seen[s.DisplayName()] {
				errs = append(errs, fmt.Errorf("%s[%d]: duplicate name %q", section, i, s.DisplayName()))
			}
			seen[s.DisplayName()] = true
		}
	}
	check("sources", c.Sources)
	check("parsers", c.Parsers)
	check("enrichers", c.Enrichers)
	// Feed sets, list health, edge statistics and `warden intel` read the
	// first block of these modules only, so a second block would be half
	// used without a word. One block holds any number of lists.
	single := map[string]int{}
	for i, s := range c.Enrichers {
		switch s.Module {
		case "enricher.iplist", "enricher.cdncheck":
			if first, dup := single[s.Module]; dup {
				errs = append(errs, fmt.Errorf("enrichers[%d]: %s is already configured in enrichers[%d]; use one block (it takes any number of lists)", i, s.Module, first))
				continue
			}
			single[s.Module] = i
		}
	}
	check("detectors", c.Detectors)
	check("enforcer.actuators", c.Enforcer.Actuators)
	check("auditors", c.Auditors)
	check("notifiers", c.Notifiers)
	check("exporters", c.Exporters)
	if c.Scorer.Enabled {
		check("scorer", []ModuleSpec{c.Scorer.ModuleSpec})
	}
	if c.Scorer.Shadow != nil && !*c.Scorer.Shadow && c.Scorer.Thresholds == "" {
		errs = append(errs, errors.New("scorer.shadow: false needs scorer.thresholds, the file warden eval writes"))
	}
	if c.Scorer.DailyBudget < 0 || c.Scorer.Timeout < 0 {
		errs = append(errs, errors.New("scorer.daily_budget and scorer.timeout must not be negative"))
	}
	if c.Analyst.Enabled {
		check("analyst", []ModuleSpec{c.Analyst.ModuleSpec})
	}
	if c.Chat.Enabled {
		check("chat", []ModuleSpec{c.Chat.ModuleSpec})
	}
	switch c.Agent.Level {
	case AgentOff, AgentAssist:
	case AgentProactive:
		check("agent", []ModuleSpec{c.Agent.ModuleSpec})
	default:
		errs = append(errs, fmt.Errorf("agent.level: %q must be off, assist or proactive", c.Agent.Level))
	}
	if c.Agent.MaxTurns < 1 || c.Agent.MaxTurns > 32 {
		errs = append(errs, errors.New("agent.max_turns: must be between 1 and 32"))
	}
	if c.Agent.UrgentPerDay < 0 || c.Agent.MaxWatches < 0 || c.Agent.MaxWatches > 20 {
		errs = append(errs, errors.New("agent.urgent_per_day must not be negative, and agent.max_watches must be 0 to 20"))
	}
	if c.Agent.DailyTokenBudget < 0 {
		errs = append(errs, errors.New("agent.daily_token_budget: must be 0 (only llm.daily_tokens) or a positive number of tokens"))
	}
	for i, tp := range c.TrustedProxies {
		if err := validTrustedProxy(tp); err != nil {
			errs = append(errs, fmt.Errorf("trusted_proxies[%d]: %w", i, err))
		}
	}
	if c.Enforcer.OnUnreachable != "queue" && c.Enforcer.OnUnreachable != "drop" {
		errs = append(errs, errors.New("enforcer.on_unreachable: must be queue or drop"))
	}
	if c.Rules.OnError != "keep" && c.Rules.OnError != "fail" {
		errs = append(errs, errors.New("rules.on_error: must be keep or fail"))
	}
	if len(c.Enforcer.Actuators) == 0 {
		errs = append(errs, errors.New("enforcer.actuators: at least one actuator is required (use actuator.dryrun)"))
	}
	if c.Web.Listen != "" {
		if err := validateWebListen(c.Web.Listen, c.Web.AllowRemote); err != nil {
			errs = append(errs, err)
		}
	}
	if l := c.Integrations.Listen; l != "" {
		host, _, err := net.SplitHostPort(l)
		ip := net.ParseIP(host)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("integrations.listen: %w", err))
		case (c.Integrations.TLSCert == "") != (c.Integrations.TLSKey == ""):
			errs = append(errs, errors.New("integrations: tls_cert and tls_key go together"))
		case c.Integrations.TLSCert == "" && host != "localhost" && (ip == nil || !ip.IsLoopback()):
			errs = append(errs, fmt.Errorf("integrations.listen %q is not loopback: set tls_cert and tls_key (keys travel in headers)", l))
		}
	}
	if c.Hub.URL != "" {
		u, err := url.Parse(c.Hub.URL)
		switch {
		case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
			errs = append(errs, fmt.Errorf("hub.url %q: want https://host:port", c.Hub.URL))
		case u.Scheme == "http" && !loopbackHost(u.Hostname()):
			errs = append(errs, fmt.Errorf("hub.url %q is not loopback: use https (the host key travels in a header)", c.Hub.URL))
		case c.Hub.CAFile != "" && u.Scheme != "https":
			errs = append(errs, errors.New("hub.ca_file needs an https:// url"))
		}
		if c.Hub.PullEvery < 10*time.Second {
			errs = append(errs, fmt.Errorf("hub.pull_every %s: at least 10s", c.Hub.PullEvery))
		}
	}
	if err := c.Policy.Validate(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// NeverTouch returns the parsed never-touch prefixes.
func (c *Config) NeverTouch() []netip.Prefix { return c.Policy.Prefixes() }

// validateWebListen requires host:port and, unless allowRemote, a loopback host.
func validateWebListen(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("web.listen: %w", err)
	}
	if allowRemote || host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("web.listen %q is not a loopback address; use an SSH tunnel, or set web.allow_remote behind a TLS reverse proxy", addr)
	}
	return nil
}

var trustedNameRE = regexp.MustCompile(`^(cdn|waf):[a-z0-9][a-z0-9-]*$`)

// validTrustedProxy accepts a CIDR, an address, or a "cdn:<provider>" /
// "waf:<provider>" name.
func validTrustedProxy(s string) error {
	if trustedNameRE.MatchString(s) {
		return nil
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	return fmt.Errorf("%q is not a CIDR, an address or a cdn:/waf: provider name", s)
}
