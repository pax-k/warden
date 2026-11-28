# Extensibility map

Every tool, dependency, engine, rule format, list, database and provider warden
uses, and for each one whether it can be swapped or added to without changing
the core. Audited 2026-11-18 on `main` (b0467fd). The file:line references
were rechecked against the code on `main` at 47fc02e.

The work is split into phases G0…G10, G for groundwork (E is taken by the
[runtime-exploits plan](runtime-exploits-plan.md)); see [Scheduling](#scheduling). Each
seam lands as the first PR of the roadmap phase that needs it, so every
abstraction ships with a real user. There is no separate "refactor"
milestone. G0 is the set of small fixes that go in before the v0.3.0 tag.
Replanned 2026-11-19: see [MVP plan](mvp-plan.md).

**Status legend.** **Pluggable**: chosen by module ID from config; adding one
means a new package and a blank import. **Configurable**: one implementation,
driven by config or data. **Hardcoded**: a Go constant, switch or concrete type,
so a change needs code in a shared package. **Mixed**: some of each.

## What is already right

- Ten module interfaces in a compile-time registry
  ([pkg/module/module.go](../pkg/module/module.go), ADR 0001). `internal/core`
  imports no concrete module.
- The Anthropic SDK appears only in `modules/{analyst,chat}/anthropic`. The
  agent loop, prompts and tools are provider-neutral, and the analyst prompts
  live once, in `analyst/internal/triage`.
- `evidence.Store` ([evidence.go:181](../internal/evidence/evidence.go)) is a
  narrow role interface over the store. G5 (#143) applied this pattern to the
  whole store.
- Custom IP feeds need config only: url, format, key_env/key_header,
  confidence, block_set, min_ratio
  ([intel.go:36-76](../internal/intel/intel.go)).
- New actuators, exporters, notifiers, auditors and detectors already plug in
  with no core change.
- The safety limits are deliberately hardcoded and re-applied in the
  enforcer. See [Keep hardcoded](#keep-hardcoded).

## Map by layer

### Ingest

| Item | Status | Where the hardcoding is | Seam (effort) |
|---|---|---|---|
| `source.file` | Configurable | Line framing only, 64 KiB cap (`maxLine`); meta holds only `path` ([file.go:31,158](../modules/source/file/file.go)) | `framing: line\|json\|multiline` (S); D7 (#158): globs, `format: line\|docker-json\|cri`, fields from the path |
| Push intake (syslog, HTTP log batches) | **Missing** | Every source reads files or the journal; an ingress controller or an edge can't send logs in | `source.syslog` (D8, #159); `POST /v1/logs` with `logs:write` (D9, #161) |
| `source.journald` | Configurable | Shells out to `journalctl -o json` ([journald.go:148](../modules/source/journald/journald.go)) | `fields:` list copied into Meta: shipped in G1 (#128) |
| Parser routing | Mixed | First parser that returns events wins; untagged records try every parser ([pipeline.go:69-94](../internal/core/pipeline.go)) | Explicit `parser:` on the source spec (S) |
| `parser.sshd` | Hardcoded | Regexes compiled in Go ([sshd.go:98-105](../modules/parser/sshd/sshd.go)) | Port to a generic parser's YAML pattern set (M) |
| `parser.nginx` | Hardcoded | Combined/common format only, fixed time layout ([nginx.go:55-57](../modules/parser/nginx/nginx.go)) | Configurable `log_format` compiled to a regex (M) |
| Generic regex / JSON parser | Pluggable data (G1) | Shipped in v0.4.0 (#128): [parser/regex](../modules/parser/regex) and [parser/json](../modules/parser/json) map named captures or JSON paths onto Event | — |
| `uaclass` | Pluggable data (G6a) | The built-in table, plus `ua_classes` from operator packs, which come first ([uaclass/pack.go](../modules/parser/uaclass/pack.go)) | — |
| Event kinds and fields | Mixed | 11 kinds, `KindIntegrationFinding` among them, plus the `derived.` and `custom.` families, declared once in `pkg/model` with a `Kinds` table and well-known field names ([kinds.go:8-41,45-98,115](../pkg/model/kinds.go)); some field names are still bare strings in enrichers, evidence, the chat prompt, rules YAML and the web UI | Field/kind registry in `pkg/model`, exported to TS through tygo (M); N1 adds `net.*` kinds and `src_port`, `dst_ip`, `dst_port`, `community_id`, `proven` ([network plan](network-plan.md)) |

### Detection and rules

| Item | Status | Where the hardcoding is | Seam (effort) |
|---|---|---|---|
| `detector.threshold` engine | Configurable rules, hardcoded engine | Rule types switched in Go; fixed `when` environment ([threshold.go:44-50,495-516](../modules/detector/threshold/threshold.go)) | — |
| expr-lang/expr | Pluggable (G6b) | A rule's `when:` compiles to a `Condition`; `lang:` picks a language added with `RegisterLang`, expr by default ([condition.go:15-39](../modules/detector/threshold/condition.go)); the Sigma generator emits expr text ([sigma.go:519-525](../internal/packs/gen/sigma/sigma.go)) | Another language (CEL) is one `RegisterLang` |
| `detector.pathprobe` | Configurable | Config keys `kind`, `fields` (path/uri/status), `key` and `labels`, defaulting to `http.req`, src_ip and T1595.003 ([pathprobe.go:54-97](../modules/detector/pathprobe/pathprobe.go)); `block_ip` only when the key is src_ip | — |
| Rule packs | Pluggable (G6a) | Sections register from their own packages (`internal/packs/section`: threshold, pathprobe, ua_classes, yara); a data section's `Install` gets each active pack's id with its content; `internal/packs` loads, compiles, tests, backtests and lists coverage through the registry and imports no concrete detector; unknown keys are unknown sections | A new engine (attribution, shape, exec) is one `section.Register`; YARA registered in I7a (`internal/scan`); its engines, yargo (in the binary) and the YARA-X `yr` binary (`engine: yr`, run only by the scan job), sit behind `internal/scan`'s `engine` (I7c); N5 plans a data-only `waf:` section exported as SecLang and Suricata rules ([network plan](network-plan.md)) |
| Drafts (chat and UI) | Pluggable (G6b) | A pack section opts in with `section.Draft` ([section.go:61-85](../internal/packs/section/section.go)); `internal/drafts` looks the section up ([sim.go:70](../internal/drafts/sim.go)). Threshold (`block_ip` only) and yara can be drafted today | A new section sets `Draft` |
| Pack fixtures | Mixed | Parsers are provisioned with `EmptyConfig`, so a config-driven parser can't be fixture-tested ([fixtures.go:90-113](../internal/packs/fixtures.go)) | Fixtures carry parser config (S) |
| rulestest coverage | Configurable | Reads `rules` and `rule_files` from any configured detector, with no switch on the module name ([rulestest/fixtures.go:121-139](../internal/rulestest/fixtures.go)); per-rule coverage comes from `module.RuleLister` ([rulestest.go:185](../internal/rulestest/rulestest.go)) | — |
| Sigma generator (offline) | Mixed | Log sources fixed to webserver and linux sshd/auth/syslog ([sigma.go:499-509](../internal/packs/gen/sigma/sigma.go)) | Put logsource mapping in the `--mapping` file (S) |
| Nuclei generator (offline) | Hardcoded | Emits pathprobe only | Fine (offline tool) |
| Correlation | Hardcoded | Exact-key grouping; "2+ rules → +1 severity" ([correlate.go:351-363](../internal/correlate/correlate.go)) | `Correlator` interface (S/M) |
| Window limits | Hardcoded | 100k keys / 1024 per key; packs and pathprobe pass 0 ([window.go:43-47](../modules/detector/internal/window/window.go)) | Config (S) |

### Enrichment and intel

| Item | Status | Where the hardcoding is | Seam (effort) |
|---|---|---|---|
| Built-in IP lists (Spamhaus DROP v4/v6, Feodo, blocklist.de, CINS, ET, GreenSnow, Tor, AbuseIPDB, ThreatFox) | Configurable | The catalogue is a Go slice ([intel.go:96-153](../internal/intel/intel.go)), mirrored by hand in docs/install.md, deploy/warden.example.yaml and `scripts/check-sources.sh` | Embedded `catalog.yaml` that generates the other three (S) |
| Feed formats (plain, spamhaus-json, threatfox-json, taxii, misp) | **Hardcoded switch** | `validFormats` plus a `Parse` switch ([intel.go:254-264](../internal/intel/intel.go)); TAXII fetch special-cased (:412); format list repeated in an error (:231) | `RegisterFormat(name, {Fetch?, Parse})` plus generic `json` (path) and `csv` (column) parsers (S/M) |
| Feed auth | Configurable | Header only ([stix.go:82-92](../internal/intel/stix.go)) | Query-param key and `Bearer` prefix (S) |
| Per-IP lookup APIs (GreyNoise, Shodan InternetDB, CrowdSec CTI, OTX, AbuseIPDB `check`) | **Missing** | `Enrich` must not do I/O; only bulk fetch exists; no 429 handling | `intel.Lookup` provider: async queue, token bucket, TTL cache; `Enrich` reads only the cache (L) |
| Geo/ASN download | **Hardcoded to DB-IP** | `DBIPBaseURL`, `DBIPFiles` ([geo/update.go:18-32](../internal/geo/update.go)); attribution keyed on "dbip" ([geo.go:156-161](../internal/geo/geo.go)) | Geo as an `intel.Source` with URL template and key_env (GeoLite2, IPinfo) (M) |
| mmdb decoding | Mixed | Any .mmdb via `files:`, but a fixed MaxMind/DB-IP struct ([geo.go:37-51](../internal/geo/geo.go)) | Field-path map per file (M) |
| Hosting ASNs (`geo.hosting`) | Hardcoded | Go table ([geo/hosting.go:8-38](../internal/geo/hosting.go)) | Data file, or cdncheck's `cloud` section (S) |
| MISP warninglists | Hardcoded data | Pinned commit, `go:embed`, no runtime refresh ([warninglist/gen.go:16-26](../modules/enricher/warninglist/gen.go)) | Refreshable `intel.Source` like cdncheck (M) |
| cdncheck | Configurable | URL and refresh configurable, schema fixed ([cdncheck.go:53-63](../modules/enricher/cdncheck/cdncheck.go)) | OK |
| CISA KEV, FIRST EPSS | Pluggable (G7a) | Each dataset is a `CVESource` ([sources.go](../modules/enricher/cve/sources.go)); KEV and EPSS give partial facts that `DB.Lookup` merges; the shrink guard defaults to 0.8 (`DefaultMinRatio`) and can be set per source with `min_ratio` ([cve.go](../modules/enricher/cve/cve.go)) | OSV and NVD are each one more `CVESource` (M) |
| debsecan, Ubuntu OVAL | Pluggable (G7a) | `CVESource` in [sources.go](../modules/enricher/cve/sources.go): KEV and EPSS give partial facts that `DB.Lookup` merges; Debian ([debsecan](../internal/intel/debsecan/debsecan.go)) and Ubuntu ([usnoval](../internal/intel/usnoval/usnoval.go)) give fixes; one shrink guard per source (`min_ratio`) | Another distribution is one more `CVESource` |
| Feed/health plumbing | **First match only** | `feedSource()` and `intelLists()` return the first enricher that implements them ([feeds.go:71-81](../internal/core/feeds.go), [pipeline.go:237-248](../internal/core/pipeline.go)); health covers iplist only. Since G0, config refuses a second `enricher.iplist` / `enricher.cdncheck` block instead of half-using it | Aggregate all implementers; give each source a status method (G2) |

### Decide and enforce

| Item | Status | Where the hardcoding is | Seam (effort) |
|---|---|---|---|
| Policy engine | Configurable | Match fields are a fixed struct ([policy.go:29-47](../internal/policy/policy.go)); kinds are a closed switch (:239-283) | Optional `match.when:` expr (M). Otherwise leave it |
| Action kinds (`block_ip`, `block_set`, `notify`) | **Hardcoded** | Kind checks spread across policy, enforcer, core/actions, feeds, decisions and keys ([model.go:230](../pkg/model/model.go)) | `KindSpec{Validate, Normalize, NeedsTTL}` registry, **mandatory in the enforcer** (M). Q11 adds IPv6 prefix targets (/48–/64) to `block_ip` under [ADR 0014](adr/0014-ipv6-prefix-bans.md) (proposed), checked in both processes |
| Enforcer dispatch | Pluggable, one actuator per kind | Duplicates are rejected ([enforcer.go:79-80](../internal/enforcer/enforcer.go)), so nftables and an edge firewall can't both handle `block_ip` | Composite / fan-out actuator (M) |
| `actuator.nftables` | Mixed | Only `table` is configurable; inet family, set names, prerouting/raw priority and the drop verdict are fixed ([nftables.go:74-163](../modules/actuator/nftables/nftables.go)) | Hook, priority and verdict config (S); actuator-provided doctor check (S) |
| Other firewalls (iptables/ipset, firewalld, pf, XDP) | Pluggable | No core change needed | New modules (M each) |
| Cloud/edge firewalls (Cloudflare, AWS SG, Hetzner) | Pluggable but in the wrong place | They would run in the root enforcer, with secrets and network egress | Unprivileged "remote actuator" class in the daemon (M) |
| Enforcer RPC | Hardcoded (keep) | JSON over a unix socket, closed method set ([rpc.go:22,207](../internal/enforcer/rpc.go)) | — |

### Output and integration

| Item | Status | Where the hardcoding is | Seam (effort) |
|---|---|---|---|
| CrowdSec decisions API | **Hardcoded in core** | `core.Decision` is shaped like LAPI ([core/decisions.go:15-76](../internal/core/decisions.go)) | Neutral `core.Ban`, with a CrowdSec encoder in integrations; plain-text, JSON and TAXII ban feeds become sibling handlers (S) |
| SOAR/EDR intake | Hardcoded | Fixed routes, `block_ip` only ([integrations.go:56-57](../internal/integrations/integrations.go), [keys.go:119](../internal/core/keys.go)) | Per-vendor intake adapters mapping onto IntegrationFinding (S each) |
| OCSF mapping | Hardcoded (fine) | Per class ([export/ocsf.go](../internal/export/ocsf.go)) | Optional `Mapper` for ECS/UDM (M) |
| Exporters http/otlp/syslog | Configurable | Closed `format:` switch; syslog facility `local0` fixed ([syslog.go:104](../modules/exporter/syslog/syslog.go)) | Facility config (S). New SIEMs are new modules |
| `notifier.webhook` | **Hardcoded payloads** | Slack `{"text"}`, Discord `{"content"}`, otherwise the raw report ([webhook.go:83-97](../modules/notifier/webhook/webhook.go)) | `template:` (text/template) with slack and discord as presets; Teams, Mattermost and PagerDuty then need config only (S) |
| Report prose | Hardcoded | `fmt.Fprintf` ([report.go:101-129](../internal/report/report.go)) | Rendered by the templates above (S) |
| Metrics | Hardcoded (in-house) | Hand-rolled Prometheus text ([metrics.go:13-93](../internal/metrics/metrics.go)) | `Sink` for OTLP metrics push (M, low priority) |
| Store (SQLite, modernc) | Mixed | Since G5 (#143), 13 role interfaces (`Events`, `Actions`, `Outbox`, `Keys`, …) and `store.Backend`, which embeds them all ([store/roles.go](../internal/store/roles.go)); the engine holds a `store.Backend` ([engine.go:31](../internal/core/engine.go)). One backend: SQLite dialect (json_extract, INSERT OR IGNORE); SQL does not leak outside `internal/store` | Postgres behind the same roles needs a dialect port and its own migrations (L, G9) |

### LLM and agent

| Item | Status | Where the hardcoding is | Seam (effort) |
|---|---|---|---|
| Analyst providers (anthropic, openaicompat) | Pluggable | — | Build tags to leave out the SDK (S) |
| `analyst.openaicompat` params | Configurable | `max_tokens` and `temperature` are config keys; finish_reason `length` gives `ErrTruncated`, and a refusal or `content_filter` gives `ErrRefused` (G4, #198) ([openaicompat.go:33-34,99,138](../modules/analyst/openaicompat/openaicompat.go), shared with chat in [modules/internal/oaiwire](../modules/internal/oaiwire)) | — |
| Chat providers (anthropic, offline, openaicompat) | Pluggable | `chat.openaicompat` shipped in G4 (#198) on the neutral `module.Chat` | — |
| Chat tool set | Seam (G4) | A registry: each tool has an `available` predicate, and `Service.AddTool` takes tools from other packages ([chat/tools.go](../internal/chat/tools.go)). Unavailable tools are neither offered nor run | the agent's and scorer's tools register here (A1, J1) |
| Analyst tools / turn cap | Mixed | `RunTool` switch ([triage.go](../modules/analyst/internal/triage/triage.go)); the turn cap is `max_turns` in each analyst's config (default 8, at most 32; G4) | Handler map (S) |
| Claude client setup | Shared (G4) | `modules/internal/claude`: config, effort, credentials and idle state, tool conversion, fallback and usage, for the analyst and chat. The OpenAI-compatible wire format is shared the same way in `modules/internal/oaiwire` | — |
| Budgets | Seam (G4) | One token ledger per UTC day ([internal/ledger](../internal/ledger/ledger.go)): `Assessment` carries its tokens, analyst and chat are charged, and `llm.daily_tokens` caps them together. The analyst's call budget and chat's token budget stay | the agent and scorer charge it (A1, J1); per-job reserves (A1) |
| Analyst readiness | Seam (R6) | `module.Idler` ([pkg/module/sends.go](../pkg/module/sends.go)): a module enabled without what it needs (analyst.anthropic without a key) is skipped and shown as information. Part of the plugin API, so third-party analysts can say the same | other analysts implement it when they gain a "no key" state |
| Default model in rendered config | Hardcoded | `claude-opus-5-5` ([setup/render.go:199](../internal/setup/render.go)); `init --analyst=anthropic\|off` (R6) picks on or off | the provider prompt arrives with A1 (#105) |

### Host audits and platform

| Item | Status | Where the hardcoding is | Seam (effort) |
|---|---|---|---|
| Package managers | **Hardcoded** | apt-get, then dnf; no zypper, apk or pacman; reboot-required check is Debian-only ([updates.go:60-86](../modules/auditor/updates/updates.go)). [internal/pkgdb](../internal/pkgdb/pkgdb.go) (E1a) already has dpkg and rpm backends that find which package owns a file (pkgdb.go:81, 166), which G7b can build on | `pkgmgr` interface {Detect, Pending, CVEs} (M) |
| sysctl baseline | Mixed | Go table, only `skip` is configurable ([sysctl.go:36-52](../modules/auditor/sysctl/sysctl.go)) | `checks:` overrides (S) |
| sshd baseline | Hardcoded | if-chain; parses the file rather than `sshd -T` ([auditor/sshd/sshd.go:110-128](../modules/auditor/sshd/sshd.go)) | Table-driven checks (S); `sshd -T` mode (M) |
| Listeners | Configurable | TCP only | Add UDP (S) |
| Setup log discovery | Data (R6) | [catalogue/services.yaml](../catalogue/services.yaml): sshd, nginx, Apache, Caddy, Traefik, each picking a profile in `catalogue/profiles/` | H1's service catalogue extends the same file ([host coverage plan](host-coverage-plan.md)); Z2 adds services found by container name, read from journald ([RareCloud plan](rarecloud-plan.md#z2-container-services-in-the-catalogue-v07)) |
| Service manager | **systemd only** | [doctor.go:378-398,541](../internal/setup/doctor.go); groups `adm systemd-journal` ([system.go:162](../internal/setup/system.go)) | `ServiceManager` on `setup.System` (M); OpenRC units (M); D10 (#163) |
| Host root | Mixed | `proc_root` in listeners and sysctl only ([listeners.go:28](../modules/auditor/listeners/listeners.go), [sysctl.go:62](../modules/auditor/sysctl/sysctl.go)); the other auditors read `/` | `host_root:` as `module.Deps.HostRoot` (S); D7 (#158) |
| Platform detection | Detected (D6, #187) | [inventory/platform.go](../internal/inventory/platform.go) names the platform (metal, vm, lxc, openvz, container, k8s-pod, gvisor, wsl) with its evidence. The capability probes are NetNS, NFTables, Datapath and the enforce Verdict in [setup/platform.go:64-195](../internal/setup/platform.go). The nftables probe checks the warden table's timeout sets, or creates and deletes a scratch `warden_probe` table ([nft_linux.go:19-23](../internal/setup/nft_linux.go)). doctor reports all of this in checkPlatform ([doctor.go:462](../internal/setup/doctor.go)). The `--target` values are a fixed list in [setup.go:144](../cmd/warden/setup.go) | Target profiles as data (M); D7–D10 (#158–#163) |
| Web UI | Configurable at build time | `ui` build tag embeds it | `web.assets_dir` to serve an external UI (S) |

### Build and release

| Item | Status | Where the hardcoding is | Seam (effort) |
|---|---|---|---|
| Arch list (amd64, arm64) | One source | release-facts.env `WARDEN_ARCHES`. The Makefile reads it (`cross`, Makefile:16, :92-95). .goreleaser.yaml `builds[].goarch` and scripts/install.sh `ARCHES` (:35) repeat it, and TestReleaseFacts (cmd/warden/release_facts_test.go) checks that they match | Done (G10, #133) |
| GitHub owner `pax-k/warden` | One source, plus a few literals | release-facts.env `WARDEN_REPO`, repeated and checked by TestReleaseFacts in install.sh `DEFAULT_REPO` (:34), .goreleaser.yaml nfpms homepage and deploy/rarecloud (cloud-init.yaml, warden-bootstrap.sh). install.sh takes a `WARDEN_REPO` override (:26-28, :96), and the cosign identity is built from it (:104). Still literal and unchecked: the systemd units' `Documentation=` lines | `WARDEN_REPO` done (G10, #133); systemd `Documentation=` stays literal |
| Default intel dir `/var/lib/warden/intel` | Repeated 5× | iplist.go:42, cve.go:206, cdncheck.go:245, auditor/runtime/runtime.go:63, updates.go:38; `cmd/warden/intel.go:43` and `internal/setup/datafiles.go:27` derive it again from `data_dir` | One constant (S) |
| CI actions | Pinned by tag | release.yml, ci.yml | Pin by SHA (S) |
| Test distros | Debian and Ubuntu | vm-lab runs debian-12, ubuntu-22.04 and ubuntu-24.04 (`WARDEN_LAB_DISTROS` in release-facts.env); the itest image is bookworm | The RHEL family in G10b (#175) |

## Cross-cutting themes

Most hotspots are one of four patterns. Fixing each pattern once is cheaper
than fixing every instance separately.

1. **Closed sets written as `switch`.** Intel formats, action kinds, pack
   sections, rule types, CVE datasets, webhook formats and package managers.
   The fix in every case is a small named registry (`map[string]Impl` with a
   `Register` function), the same idea as `pkg/module` but for parts inside a
   module.
2. **Generic adapters are missing.** Each one turns "write Go" into "write
   config": `parser.regex`/`parser.json`, `json`/`csv` feed formats, webhook
   templates, `chat.openaicompat`, an `intel.Lookup` provider.
3. **Concrete types where a role interface would do.** `*store.Store` (done
   in G5, #143); packs
   and drafts importing `threshold`/`pathprobe`; `feedSource()`/`intelLists()`
   taking only the first match; the CrowdSec shape inside core.
4. **Catalogues and schemas as code, kept in step by hand.** The intel
   catalogue (4 places), event field names (Go, YAML rules, chat prompt,
   React), the intel dir (5), the arch list (3), the repo owner. Make one
   source and generate the rest, the way tygo already does for types.

## Fixed in G0 (before v0.3.0)

Found by this audit, fixed in [#127](https://github.com/pax-k/warden/issues/127):

- **The enforcer failed open for new kinds.** `validate` checked never_touch
  and TTL only for `block_ip` and `block_set` and returned nil for any other
  kind with an actuator. It now refuses such kinds, and `NewLocal` refuses an
  actuator that handles one ([enforcer.go](../internal/enforcer/enforcer.go)).
  No shipped actuator handled another kind, so nothing was exposed.
- **`warden geoip lookup` ignored the configured `files:`** and always opened
  the DB-IP files, so it could disagree with the enricher. It now reads exactly
  what `enricher.geoip` reads ([cmd/warden/geoip.go](../cmd/warden/geoip.go)).
- **`exporter.otlp` wrote `"1.3.0"` by hand**; it uses `export.OCSFVersion`.
- **The edge-deny metric matched a reason substring**; it uses
  `policy.EdgeDenied`.
- **A second `enricher.iplist` or `enricher.cdncheck` block was half used.**
  Feed sets, list health, edge stats and `warden intel` read only the first
  one. Config now refuses the second block with a clear error; G2 lifts the
  limit.
- **The chat agent was offered tools that could only fail.** `draft_rule` and
  `create_watch` are hidden when the daemon has no drafts or watches.
- **The agent plan claimed a `chat.openaicompat` module**; it does not exist
  yet (G4).

## Keep hardcoded

These limits are the safety model; making them configurable would weaken it.

- `AlwaysNeverTouch`, `HardMaxTTL` (30d), feed caps and the feed name regex,
  re-checked inside the enforcer ([policy.go:25,74](../internal/policy/policy.go), [enforcer.go:52,111](../internal/enforcer/enforcer.go)).
- Chat, analyst, agent and hub proposals are always `ask` today, whatever
  the rules say ([policy.go:312-327](../internal/policy/policy.go), ADR 0005,
  ADR 0013, [ADR 0015](adr/0015-model-autonomy-under-policy.md)). From v0.7
  (J5, A6), analyst and agent proposals may be auto when an operator rule
  names them, under these ceilings: `block_ip` on the
  incident key only, TTL ≤ 24h after escalation, no spoofable, benign or
  edge target, the model rate limit's 30/h maximum, the breaker (3
  reversals in 24h), and the measured-model gate.
  SOAR proposals need an explicit rule. CDN/WAF edges are always denied.
- Feed prefixes no wider than /8 (IPv4) or /16 (IPv6), and never in
  `SpecialRanges` (private, loopback, link-local, multicast, reserved):
  `MinFeedBits4`, `MinFeedBits6` and `SpecialRanges`
  ([policy.go:506,514](../internal/policy/policy.go)). Ban targets must be
  plain unicast with no IPv6 zone (`CheckBanAddr`). Both are checked in the
  daemon and in the enforcer.
- The closed RPC method set, the 32 MB frame cap, the peer UID check (made
  before anything is decoded), at most 2 requests decoded at once and at
  most 1M receipts per reconcile ([rpc.go:40-48](../internal/enforcer/rpc.go)).
  Keep these closed even if actuators become more pluggable.
- A proposal whose evidence includes a `net.*` event with `proven: no`
  (no handshake or reply, so the source address may be spoofed) is decided
  `ask` at most ([network plan](network-plan.md) N4, planned).
- Integration scopes, which include no approve or unban scope.
- Hub proposals (`by: hub:<origin>`) are always forced to `ask`, and at most
  100 wait at once; only operator-approved bans are shared
  ([ADR 0013](adr/0013-thin-hub.md), [hub plan](hub-plan.md) W2).
- What `warden harden apply` may write: two target files
  (`/etc/ssh/sshd_config.d/10-warden.conf`, `/etc/sysctl.d/99-warden.conf`)
  and the fixable settings listed in the sshd and sysctl auditors. Only the
  operator's own command writes them ([ADR 0012](adr/0012-operator-applied-hardening.md),
  [harden plan](harden-plan.md) F1, F2).
- The analyst output sanitizer and its cap of 3 proposals; `pkg/llmsafe`;
  the safety paragraphs in the system prompts; at most 3 chat writes per
  message; propose TTL bounds of 1-168h; the read-only Toolbox.
- Model prices: a dated table in `internal/llmprice`, matched by exact model
  id, with no config key. An unknown model shows no price, never $0
  ([console plan](console-plan.md) M2, planned).
- Keyless cosign signing.

## Scheduling

| Phase | Issue | Milestone | Lands with |
|---|---|---|---|
| G0 fixes before v0.3.0 | [#127](https://github.com/pax-k/warden/issues/127) | v0.3 Threat intel | the v0.3.0 release |
| G1 generic parsers and an event schema (landed, PR #186) | [#128](https://github.com/pax-k/warden/issues/128) | v0.4 Production on RareCloud | R6 profiles (#19), Caddy and JSON app logs; later runtime-exploits E2 `parser.fault` (#117), R7 (#20), E5 `parser.auditd` (#125), H9 Postfix parser (#51), I16 `source.falco` (#55), I9 (#54), E4a (#119), E6 derived kinds (#121) |
| G2 intel source registry | [#129](https://github.com/pax-k/warden/issues/129) | v0.6 Coverage and posture | SpiderFoot S2 `auditor.reputation` |
| G3 per-IP lookup providers | [#130](https://github.com/pax-k/warden/issues/130) | v0.6 Coverage and posture | Nothing yet: its consumer, SpiderFoot S3 `ip_info`, is unscheduled (A2, #106 and #214, closed without an `ip_info` tool) |
| G4 LLM provider parity (landed, PR #198) | [#131](https://github.com/pax-k/warden/issues/131) | v0.5 MVP | A1 agent core (#105), J1 scorer (#104) |
| G5 store role interfaces (landed, #143) | [#132](https://github.com/pax-k/warden/issues/132) | v0.4 Production on RareCloud | P0c decision log (#3), J1, A1 |
| G10 one source for release facts (Debian and Ubuntu) (landed, PR #188) | [#133](https://github.com/pax-k/warden/issues/133) | v0.4 Production on RareCloud | distribution plan D0 |
| G10b the RHEL family in the lab and smoke | [#175](https://github.com/pax-k/warden/issues/175) | v0.6 Coverage and posture | Rocky, AlmaLinux and CentOS Stream in the lab; G7b (#174) |
| G6 pack-section registry (G6a landed, PR #223; G6b landed, PR #242) | [#134](https://github.com/pax-k/warden/issues/134) (G6a), [#195](https://github.com/pax-k/warden/issues/195) (G6b) | v0.5 MVP | I7 YARA packs (#52); then I9 osquery pack (#54), runtime-exploits E3 `attribution:` (#122) and E4b `shape:` (#123) sections, K4 `exec:` (#92) |
| G7a Ubuntu CVE data and `CVESource` (landed, PR #194) | [#135](https://github.com/pax-k/warden/issues/135) | v0.4 Production on RareCloud | I13's Ubuntu leftover; A4 retro-hunt (#110) |
| G7b the `pkgmgr` interface | [#174](https://github.com/pax-k/warden/issues/174) | v0.6 Coverage and posture | G10b (#175) |
| G8 action-kind registry and composite actuators | [#136](https://github.com/pax-k/warden/issues/136) | v0.9 Kernel and prevention | `source.ebpf` actuators (#58), R9 deny-map (#22); needs an ADR |
| G9 backend-neutral core for the hub | [#137](https://github.com/pax-k/warden/issues/137) | v1.0 Fleet | warden-hub #183 (the rest of #61) |

Folded into existing phases rather than given a G number:

- **R7 (#20):** an explicit `parser:` on a source spec. (The journald
  `fields:` list moved into G1, because E2 needs `UNIT=` and `COREDUMP_*` in
  v0.5.)
- **R6 (#19), done:** setup log discovery as data (`catalogue/services.yaml`,
  with Caddy and Traefik), profiles and conf.d, `warden init --analyst=`.
- **I10 (#59):** the sysctl and sshd baselines become the first check packs.

Unscheduled until a phase asks for them: webhook templates (Teams, Mattermost,
PagerDuty), a `Correlator` interface, ECS/UDM mappers next to OCSF, an
unprivileged class for cloud-firewall actuators (part of G8's open question),
`source.file` framing options, and window limits in config.

### G0: fixes before v0.3.0

See [Fixed in G0](#fixed-in-g0-before-v030).

### G1: generic parsers and an event schema

Shipped in v0.4.0 (#128, PR #186).

`parser.regex` (named captures) and `parser.json` (JSON paths) mapped onto
Event by config; kinds and well-known fields declared once in `pkg/model` and
exported to the dashboard through tygo; fixtures that carry parser config;
`detector.pathprobe` with configurable kind, fields and key; a journald
`fields:` list copied into record meta (E2 needs `UNIT=` and `COREDUMP_*`).
Stretch: port `parser.sshd`'s patterns to a shipped pattern set without
changing the replay corpus. This is the largest gain in reach: Caddy, Traefik,
Postfix, Docker and Falco become config. The
[runtime-exploits plan](runtime-exploits-plan.md) adds kinds (`service.fault`,
`proc.exec`, `derived.*`) and parsers (`parser.fault`, `parser.auditd`)
in v0.5 and v0.7: they declare their kinds in the schema, and `parser.fault`
can be a pattern set on `parser.regex`. Land G1 before E2 (#117) where
possible.

### G2: intel source registry

A feed format registry with generic `json` and `csv` formats; query-param and
`Bearer` keys; one embedded catalogue for built-in sources (IP lists,
cdncheck, KEV, EPSS, `debian-security` and `ubuntu-security`, the USN OVAL
source from G7a) that generates
install.md, the example config and `scripts/check-sources.sh`; every enricher
block read (lifting G0's one-block rule); health for cdncheck, CVE and geo
data; one intel directory constant; hosting ASNs as data.

### G3: per-IP lookup providers

`intel.Lookup`: an asynchronous queue, a token bucket per provider, a TTL cache
in the store, 429 handling. `Enrich` reads only the cache. First providers:
Shodan InternetDB, GreyNoise community, AbuseIPDB check. Its consumer,
SpiderFoot S3's `ip_info` tool, is unscheduled. When to look up is an open
question the phase plan settles (v0.6 brief, no operator gate). The
proposal is S3's rule: look an address up only when an incident is created
or chat asks, not on every `Enrich` miss.

### G4: LLM provider parity

`chat.openaicompat` on the existing neutral `module.Chat`; `max_tokens`,
`temperature` and finish_reason in `analyst.openaicompat`; shared Claude client
setup; `Assess` returns usage, and analyst, chat, agent and scorer share one
token ledger; a chat tool registry with an availability check; the analyst
turn cap in config.

### G5: store role interfaces

Role interfaces next to `evidence.Store`; core, drafts and packs take the ones
they use. New v0.4 and v0.5 tables (decision log, agent runs) go behind their interface.
SQLite stays the only backend.

*As built:* `internal/store/roles.go` defines one role per table group
(events, incidents, actions, findings, state, feed sets, outbox, keys, drafts,
rule reloads, chat, watches, maintenance) and `store.Backend`, which embeds them
all. The engine holds a `store.Backend` and hands it to chat, drafts, packs and
ctl. `drafts.Simulate` takes an `EventSource`, and the packs reloader takes
`packs.Store` (state and rule reloads).

### G6: pack-section registry

`RegisterSection(name, decode, validate, compile)`; threshold, pathprobe and
ua_classes become registered sections; fixtures, backtest, coverage (through
`RuleLister`) and drafts work for any section; `internal/packs` and
`internal/drafts` stop importing concrete detectors; `ua_classes` in operator
packs; a `Condition` interface with `lang:` on threshold rules (expr stays the
default). Split on 2026-11-19: G6a (#134, v0.5) is the registry and
packs, fixtures, backtest and coverage through it (what I7's YARA packs
need); G6b (#195, v0.5, after G6a) is drafts for any section and the
`Condition` interface (H6's drafted parsers need it). G6a done (2026-11-19): the
registry is `internal/packs/section`; the replay simulator moved to
`internal/simulate`, so `internal/packs` no longer depends on drafts. G6b
done (2026-11-19): a section opts into drafts with `section.Draft`
(`Validate`, `Canonical`, `ProposesKind`); `internal/drafts` parses
`<section>: [entry]` (a bare rule is a threshold draft) and imports no
detector; threshold's `when:` compiles through `threshold.RegisterLang`
(`lang:`, `expr` by default). In v0.5 because I7's
YARA packs need it; the runtime-exploits plan
adds two more sections in v0.7: `attribution:` (E3, #122) and `shape:` (E4b,
#123). Land G6 before E3, so those are registered sections instead of two more
special cases.

### G7: distro-neutral updates and CVE data

A `pkgmgr` interface (apt, dnf, zypper, apk); a `CVESource` interface whose
partial facts are merged (KEV, EPSS, debsecan, then Ubuntu); a shrink guard
per source. Split on 2026-11-19: G7a (#135, v0.4) is the Ubuntu CVE data and
`CVESource`; G7b (#174, v0.6) is the `pkgmgr` interface.

G7a done (2026-11-19): the Ubuntu source is Canonical's per-release USN OVAL
(`com.ubuntu.<codename>.usn.oval.xml.bz2`, about 1.7 MB a day, CC BY-SA 4.0).
OSV was rechecked and not used: osv.dev's Ubuntu zip is 819 MB, its
per-release zips stopped in 2024, and Canonical's own OSV tarball is 60 MB
for every release. The os-release mapping covers Debian and Ubuntu,
including derivatives that set `UBUNTU_CODENAME`.

### G8: action-kind registry and composite actuators

A `KindSpec` registry used by policy, core and the enforcer, which keeps G0's
rule that a kind without checks is refused; a composite actuator so nftables
and a proxy deny-map can share `block_ip`; nftables hook, priority, verdict
and set names in config; actuator-provided doctor checks. Open question: where
cloud or edge firewall actuators run, since they need secrets and network and
so do not belong in the root enforcer. New action kinds need an ADR.

### G9: backend-neutral core for the hub

A neutral ban type in core with the CrowdSec LAPI shape as an encoder in
`internal/integrations` (plus plain-text and JSON encoders); a second store
backend (Postgres) behind G5's interfaces; a metrics sink interface.

### G10: one source for release facts

Shipped in v0.4.0 (#133, PR #188), for Debian and Ubuntu.

One architecture list read by goreleaser, the Makefile and install.sh;
`WARDEN_REPO` in install.sh with the cosign identity derived from it; GitHub
Actions pinned by SHA; Debian and Ubuntu in the VM lab.
Split on 2026-11-19: G10 (v0.4) covers Debian and Ubuntu; G10b (#175, v0.6)
adds Rocky, AlmaLinux and CentOS Stream. Rocky is not in the lab yet:
`WARDEN_LAB_DISTROS` lists only Debian and Ubuntu. Built: the facts live in
`release-facts.env`, which the Makefile, `scripts/release.sh` and
`scripts/vm-lab.sh` read. goreleaser (`goarch` is not templated) and
install.sh (run from `curl | sh`) repeat them, and `TestReleaseFacts` in
`cmd/warden` fails when they drift or an action is not pinned by SHA.
