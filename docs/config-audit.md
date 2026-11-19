# Config audit: what is hardcoded, and where it should live

Audited 2026-11-18 on `v0.3/e0-fixes`. It covers values, limits, lists,
levels and decisions that live in Go or TypeScript instead of config. The
companion [extensibility-map.md](extensibility-map.md) covers seams (swapping
implementations); this document covers values. Line numbers were checked
when this was written and rechecked on `main` at 47fc02e. Bugs marked ✔ were reproduced by reading the code; the
others come from the sweep and still need a check.

## Where things should live

| Home | What belongs there | Rule of thumb |
|---|---|---|
| **warden.yaml** | Anything shaped by the host or the deployment, anything that should be reviewed in git or Ansible, everything the enforcer reads | Restarting or sending SIGHUP is fine. This file stays the source of truth and sets the bounds. |
| **Env** | Secrets, plus how the process finds its config | Keep the existing `*_env` indirection: config names the variable and the value never sits in YAML. No policy or thresholds in env. |
| **Data YAML** (embedded, overridable) | Catalogues and tables: feed lists, ASN tables, Sigma mappings, audit baselines | Today they are Go maps. Embed them like `pathprobe/pack.yaml` and let operator files extend them. |
| **Web UI (server-side)** | Things an operator tunes after seeing something on the dashboard | Live, reversible, audited, and always inside the bounds the file sets. |
| **Web UI (browser prefs)** | Per-viewer display choices | localStorage, never affects detection |
| **Keep in code** | The safety model (see [extensibility-map.md#keep-hardcoded](extensibility-map.md#keep-hardcoded)) plus wire formats and memory bounds | Moving these into config would weaken the model. |

### How UI-edited settings should work

There is already a working pattern for this: pack mode
(`pack_mode:<id>@<version>`, [monitor.go:20](../internal/packs/monitor.go)) and
feed mode ([feeds.go:97](../internal/core/feeds.go)) are kept as overrides in
store state. Generalise it:

1. **Overlay, not rewrite.** A UI change is stored as an override on top of
   `warden.yaml`. Warden never writes the operator's file.
2. **Keyed to the file.** Each override records a hash of the file section it
   overrides. If the section changes on disk, the override is flagged as stale
   and dropped, the same way a new pack version goes back to its declared mode.
3. **Tighten freely, loosen within bounds.** The UI can always make things
   stricter: add a `never_touch` entry, lower a TTL, raise a threshold, move to
   dryrun. Loosening (switching to enforce, adding an `auto` rule, raising the
   rate limit) is allowed only up to limits in the file, and only for sections
   the file lists, e.g. `web.editable: [policy.mode, policy.rules, detectors.overrides]`.
4. **Daemon only.** The enforcer keeps reading its own file (ADR 0002). An
   extra `never_touch` entry added in the UI is applied by the daemon's
   policy. The enforcer's own list stays the hard floor.
5. **Visible.** Every change is recorded with a before and after, published
   on the stream and sent to notifiers. The System page marks overridden
   values with a "reset to file" control.

The engine can already swap policies live (`ReloadPolicy`,
[status.go:65](../internal/core/status.go)), but only SIGHUP calls it. Policy
is therefore the cheapest section to make editable first.

## 1. Into warden.yaml (new keys)

The defaults stay the current values. Group them under the existing sections.

| Proposed key | Today | Where |
|---|---|---|
| `policy.pending_hold` / `policy.deny_hold` | 24h / 10m consts, **copied by hand** into the simulator | [actions.go:18-19](../internal/core/actions.go), [sim.go:149,152](../internal/drafts/sim.go) |
| `enforcer.timeout` | 10s; a 100k-prefix `block_set` can exceed it and then counts as "unreachable" | [rpc.go:273](../internal/enforcer/rpc.go) |
| `enforcer.feed_sync_every` / `reconcile_every` | 5m / 15m | [actions.go:445,450](../internal/core/actions.go) |
| `store.queue_size`, `store.batch` | 4096 / 512 | [store.go:75,164](../internal/store/store.go) |
| `analyst.queue_size` | 256, overflow dropped | [analyst.go:45](../internal/core/analyst.go) |
| `analyst.max_turns` | 8 (chat has `max_turns`, the analyst doesn't) | [triage.go:22](../modules/analyst/internal/triage/triage.go) |
| `analyst.samples`, `analyst.sample_lookback` | 3 raw lines, 1h. These control what is sent to the model (privacy and cost) | [triage.go:120,128](../modules/analyst/internal/triage/triage.go) |
| `analyst.evidence_lookback`, `analyst.evidence_max_events` | 24h / 20000. Changing them changes evidence hashes, so bump `Version` | [evidence.go:36,39](../internal/evidence/evidence.go) |
| `analyst.reassess_after` | silently reuses `correlation.window` | [analyst.go:87](../internal/core/analyst.go) |
| `reporting.queue_size`, `reporting.notify_timeout` | 256 (drops with **no metric**), 30s | [report.go:33,76](../internal/report/report.go) |
| `reporting.system_alert_severity`, `system_alert_dedup` | high, 15m | [failures.go:125-272](../internal/core/failures.go) |
| `export.batch / every / max_backoff / timeout` (per exporter) | 500 / 5s / 5m / 30s | [export.go:31-33,139](../internal/core/export.go) |
| `export.outbox_max_age`, `export.stale_after` | 7d (unsent rows are **deleted**), 15m | [export.go:34-35](../internal/core/export.go) |
| `web.session_ttl`, `web.login_fail_limit` / `window` | 12h; 10 per minute per client, 100 across all clients | [web.go:32,38-40](../internal/web/web.go) |
| `integrations.rate_limit {burst, per_sec}` (per key later) | 30 / 5 | [integrations.go:39-40](../internal/integrations/integrations.go) |
| `rules.backtest_window`, `rules.drafts_dir` | 7d package var; `data_dir/rules.d` | [reload.go:36](../internal/packs/reload.go), [main.go:177](../cmd/warden/main.go) |
| `drafts.max_pending`, `drafts.sim_max_events` / `sim_max_time` | 50; 2M events / 20s | [drafts/service.go:26](../internal/drafts/service.go), [sim.go:22-23](../internal/drafts/sim.go) |
| `chat.tool_timeout`, `chat.max_tool_bytes`, `chat.max_conversation_len` | 30s, 48000 (sets token cost), 400 | [chat/service.go:30,380](../internal/chat/service.go), [tools.go:22](../internal/chat/tools.go) |
| `watches.max`, `watches.min_cooldown` | 20, 10m | [watch.go:18-19](../internal/core/watch.go) |
| `health.edge_share_warn`, `health.edge_min_total`, `health.intel_late` | 0.5, 100, 1h | [health.go:169-170](../internal/core/health.go), [intelhealth.go:21](../internal/core/intelhealth.go) |
| `intel.http_timeout`, `intel.proxy` | 5m, no proxy at all | [source.go:55](../internal/intel/source.go), [geo/update.go:45](../internal/geo/update.go) |
| `geoip.base_url`, `geoip.files` | db-ip.com, Country and ASN only (no City, so no map); only a CLI flag can change it | [geo/update.go:19,29-32](../internal/geo/update.go) |
| `enricher.cve.debian_url`, download caps | hardcoded tracker URL; 32/64/64 MiB | [debsecan.go:20](../internal/intel/debsecan/debsecan.go), [cve.go:322-330](../modules/enricher/cve/cve.go) |
| `detector.pathprobe` options **for packs** | packs always use threshold 3, 10m, medium | [packs.go:348](../internal/packs/packs.go) |

Smaller module knobs: the webhook timeout of 10s
([webhook.go:54](../modules/notifier/webhook/webhook.go)), the syslog
facility local0 ([syslog.go:113](../modules/exporter/syslog/syslog.go)), OTLP
`service.name` and resource attributes
([otlp.go:75](../modules/exporter/otlp/otlp.go)), the Splunk sourcetype
([http.go:108](../modules/exporter/http/http.go)), the OCSF action
severity_id, always 1 ([ocsf.go:127](../internal/export/ocsf.go)), a timeout
for both Anthropic modules, temperature and max_tokens for openaicompat
([openaicompat.go:76](../modules/analyst/openaicompat/openaicompat.go)), the
sshd idents (add `sshd-auth` for OpenSSH 10,
[sshd.go:46](../modules/parser/sshd/sshd.go)), and the lynis binary path.

### Defaults that are wrong or mislead today

- `policy.max_ttl` above 30d silently becomes **7d**, while the enforcer clamps
  the same value to 30d ✔ **Fixed:** capped at 30d, as docs/policy.md says
  ([policy.go:91](../internal/policy/policy.go)).
- Setting `policy.escalation` for any kind drops the built-in `block_ip`
  ladder, because the defaults apply only when the whole map is nil ✔
  ([policy.go:94-99](../internal/policy/policy.go)). **Fixed:** defaults apply
  per kind; `block_ip: []` turns escalation off.
- `rate_limit.max_actions: 0` cannot mean "none", because 0 becomes 60
  ([policy.go:80](../internal/policy/policy.go)).
- A built-in intel list cannot be set to confidence 0, because 0 reads as
  unset ([intel.go:169](../internal/intel/intel.go)).
- The comment `daily_token_budget … 0 = no cap` is wrong: 0 becomes 2M ✔
  ([warden.example.yaml:195](../deploy/warden.example.yaml), [config.go](../internal/config/config.go)).
  **Fixed:** the comments now say a negative value means no cap, which is
  what the code does.
- The default `rule:*` → `auto` rule has no confidence floor ✔
  ([render.go:151](../internal/setup/render.go), [warden.example.yaml:121](../deploy/warden.example.yaml)). With
  enforce on, `http-4xx-flood` (confidence 1) auto-bans. **Fixed:** a rule
  before it sends `rule:*` proposals with `confidence: "<2"` to `ask`.
  Rules without labels still match the `auto` rule, so approved drafts keep
  blocking as ADR 0005 says.
- The example `never_touch` leaves out 169.254.169.254, which `warden init`
  seeds. The init seed itself leaves out fc00::/7, 100.64.0.0/10 (CGNAT and
  Tailscale) and the v6 IMDS address
  ([detect.go:44](../internal/setup/detect.go)). **Fixed** in both.
- The 32 MiB RPC frame cap is fixed, while `enforcer.feeds` caps can be
  raised in config. Derive the cap from the configured feed caps
  ([rpc.go:40](../internal/enforcer/rpc.go)).

## 2. Into data YAML (Go tables today)

| Table | Where | Note |
|---|---|---|
| Built-in intel catalogue (10 feeds: URL, refresh, confidence) | [intel.go:96-153](../internal/intel/intel.go) | The AbuseIPDB `confidenceMinimum=90` is buried in the URL |
| Hosting/cloud ASNs, org-name words | [geo/hosting.go:8-38](../internal/geo/hosting.go) | Add `extra_hosting_asns` |
| Debian codename → major | [debsecan.go:38](../internal/intel/debsecan/debsecan.go) | Needs a code change for each Debian release; fall back to `VERSION_ID` |
| Probed-path classes | [evidence.go:155-164](../internal/evidence/evidence.go) | |
| Audit baselines: SUID allowlist, sysctl checks, sshd checks and their severities | `modules/auditor/{suid,sysctl,sshd}` | Config can only skip checks today, not add them |
| Sigma field mapping and logsource routing | [sigma.go:34-44,499-509](../internal/packs/gen/sigma/sigma.go) | `--mapping` already merges over it |
| Nuclei denylist, common files, payload regex | [nuclei.go:166-183](../internal/packs/gen/nuclei/nuclei.go) | The regex misses URL-encoded payloads (`..%2fetc%2fpasswd` survives in `packs/nuclei-cves.yaml`) |
| `warden init` log probe paths | [catalogue/services.yaml](../catalogue/services.yaml) (R6) | Caddy and Traefik added in R6; still misses vhost logs |
| UA classes in operator packs | [packs.go:128](../internal/packs/packs.go) | Rejected today |
| Path-probe labels (confidence 2, T1595.003) | [pathprobe.go:331](../modules/detector/pathprobe/pathprobe.go) | Should be pack metadata |
| List names globbed in `rules/intel.yaml` | rules/intel.yaml:11 | Match on `intel.confidence >= 3` instead |

## 3. Env

The current pattern is right. Secrets reach the process only through
variables that config names (`api_key_env`, `token_env`, `key_env`,
`url_env`). Keep env that narrow. The gaps are wiring bugs, not missing
variables:

- ~~`warden-intel.service` has no `EnvironmentFile`~~ Not a bug. The intel
  keys are kept out of `warden.env` on purpose: they go in a `systemctl edit
  warden-intel.service` drop-in, so the daemon never sees them
  ([install.md](install.md), "Keys are read by `warden intel update` only").
  Pointing the unit at `warden.env` would hand the daemon's secrets to the
  downloader.
- `warden init` and the login page each hardcoded `WARDEN_WEB_TOKEN`. The
  rendered config sets the same name, so they agreed, but nothing tied them
  together. **Fixed:** they use `config.DefaultWebTokenEnv`, and
  `/api/session` returns the configured `token_env` for the login hint.
- Add `WARDEN_CONFIG` as the fallback for `--config`
  ([main.go:71](../cmd/warden/main.go)). This helps containers and the VM lab.
- The binary path in the systemd units (`/usr/local/bin`) and in the package
  postinstall (`/usr/bin`) disagree. Template it at package build time; it
  should not be an env var.

## 4. Into the web UI

### Write surface today

Approve and reject, unban, pack mode, feed mode, rule reload, drafts,
watches (pause, notify, delete), keys, run audit, and chat. Nothing in policy
can be written. The System page header ("Read-only: change the config file and
restart") is wrong twice: policy reloads on SIGHUP, and packs and feeds can be
changed live ✔ ([System.tsx:23](../web/src/pages/System.tsx)). **Fixed.**

### Tier 1: make editable (overlay model above)

| Setting | Why live | Note |
|---|---|---|
| `policy.mode` dryrun ↔ enforce | The biggest switch an operator uses, today a file edit plus SIGHUP | `ReloadPolicy` exists. Confirm, audit and notify; enforce only if the file allows it |
| `policy.rules` | Tuning auto/ask after looking at proposals | Simulate against stored proposals before saving (the drafts simulator already judges policy) |
| `never_touch` **add** | Belongs on the IP page next to Unban | Applies in the daemon; the enforcer's list stays the floor |
| `rate_limit`, `escalation`, `default` | Within the file's bounds | |
| **Per-rule overrides** by rule id: `count`, `window`, `severity`, propose on/off | Thresholds in `rules/*.yaml` can be tuned today only by copying the whole file | Most valuable non-policy item. Also add `detector.threshold.overrides` in the file for the same thing |
| Watches: a create form, and edits to threshold, window and severity | `POST /v1/watches` exists, but no component calls it | |
| Notifiers: mute, test send, `reporting.alert_min_severity` | Incident noise control | |
| Analyst: enabled, `min_severity`, `daily_budget` | Cost control | Show today's usage; the chat budget is fetched but never rendered |
| `log_level` | Debugging without a restart | |

### Tier 2: display only (missing from `GET /v1/config`)

Exporters, chat, web, metrics, integrations, `store.drop_*`,
`enforcer.feeds` caps, analyst `max_concurrent` and `timeout`,
`trusted_proxies`, `log_level` ([routes.go:406-432](../internal/ctl/routes.go)).
Also ✔ `policyRuleView` leaves out the `kev` matcher, so a KEV-only rule shows
as matching more than it does ([routes.go:382](../internal/ctl/routes.go)),
which is exactly what its own comment warns against. **Fixed**, with a test
that every `policy.Match` field reaches the view.

### Stay file-only

Listen addresses, TLS, sockets, `data_dir`, retention, the module lists,
`rules.dirs` / `on_error`, the whole enforcer section, and credentials.
Changing any of these needs a restart or changes the trust boundary.

### Browser preferences (localStorage)

Refresh intervals ([queries.ts](../web/src/api/queries.ts): 15s, 30s, 60s),
default ranges (Live 24h, Events 24h, IP 7d), row counts (live feed 200,
lists 200, "needs you" 5), timezone (local, UTC or host), and globe drift.

### The server should send these instead of TS copying them

tygo already generates the constants, but the UI hand-writes: `SEVERITIES`
and `severityRank`, action and incident statuses, event kinds (Events.tsx:35
misses plugin kinds), key scopes, policy, pack and feed modes, health states,
stream update types, chat stop reasons, the chat 8000-character limit, the
"last 24h" feed window, the "counts above 10" evidence note and the
2000-bucket cap. Each one will drift as the Go side changes.

## 5. Bugs found along the way

| | Bug | Where |
|---|---|---|
| ✔ fixed | A threshold rule with `count` above 1024 can never fire: each key keeps at most 1024 entries, and validation doesn't reject it | [window.go:47](../modules/detector/internal/window/window.go), [threshold.go:374](../modules/detector/threshold/threshold.go) |
| ✔ fixed | Temporal rule state has no size limit when `max_keys` is 0, which is the default and always the case for pack rules. Ordered state is never swept | [threshold.go:233-234,670-687](../modules/detector/threshold/threshold.go), [packs.go:337](../internal/packs/packs.go) |
| ✔ fixed | The critical `cve-probe-answered` signal also fires on 3xx, so catch-all redirects raise false criticals | [pathprobe.go:219,325](../modules/detector/pathprobe/pathprobe.go) |
| ✔ fixed | The intel timer (`hourly` plus a 20m random delay) combined with the strict `< Refresh` skip makes the 1h tor-exits list skip every other run | [warden-intel.timer](../deploy/systemd/warden-intel.timer), [source.go:67](../internal/intel/source.go) |
| ✔ fixed | The Events and incident log tables take MM-DD from the server's timestamp text but hh:mm in browser local time, so rows near midnight can show the wrong date | [Events.tsx:47](../web/src/pages/Events.tsx), Incidents.tsx:304 |
| fixed (#156) | journald: an entry over 1 MiB stops the scanner, and `cmd.Wait` then blocks forever | [journald.go:156-158,169](../modules/source/journald/journald.go) |
| | The fixture incident window is hardcoded to 1h instead of following `correlation.window` | [fixtures.go:35](../internal/packs/fixtures.go) |
| fixed (#156) | The triage events query uses `time.Now()`, not the injected clock, which breaks replay | [triage.go:150-153](../modules/analyst/internal/triage/triage.go) |
| | The Posture page's "last audit" uses `Date.now()` and ignores the replay clock | Posture.tsx:32 |
| fixed (#156) | When `max_files` is hit, the SUID auditor silently skips the remaining roots | [suid.go:103-105](../modules/auditor/suid/suid.go) |

## Suggested order

1. **G0-sized fixes** (before v0.3.0): done on `v0.3/config-fixes`, except
   the RPC frame cap (it sits on the enforcer's privilege boundary, so it
   gets its own change), `max_actions: 0` and intel confidence 0 (both need
   a "set vs. unset" type change).
2. **Config keys** in section 1, together with the module that owns them,
   plus a test that `configView` lists every config field.
3. **Policy overlay and editor in the UI** (tier 1, policy rows): the first
   user of the overlay store.
4. **Per-rule overrides** (file and UI), then the data-YAML moves alongside
   G1/G2 in the extensibility map.
