# Plan: network evidence (Suricata and Zeek as the sensor, virtual patches for the proxy WAF)

Status: scheduled. N1–N4 are in v0.6 Coverage and posture, approved with the
[v0.6 brief](milestones/v0.6-coverage.md) on 2026-11-28; N5–N7 are in v0.7
Runtime exploits. See [Order and milestones](#order-and-milestones).
Issues #286–#292. Phases are marked N1…N7. They build on G1 generic parsers
(#128, done), G6 the pack-section registry (done), the CRS corpus (#47,
done), H1 the service catalogue (#148) and I14's `selfscan` tag (#67).

## Question

warden watches services that log: sshd, nginx, Postfix. A port scan, a
probe of Redis or Postgres, or an exploit against a service that logs
nothing never reaches it. A single HTTP request carrying a CVE payload
lands before any ban. Can warden see traffic on every port, and help block
single-request web exploits, without any warden process sitting in the
traffic path ([ADR 0008](adr/0008-deployment-model-and-integrations.md))?

## Short answer

1. **Suricata or Zeek is the network sensor; warden reads what they write.**
   The operator runs Suricata (passive AF_PACKET IDS) or Zeek. warden tails
   their JSON output and turns alerts, anomalies and flows into events
   (N1–N3). warden captures no packets and links no code from either tool.
2. **Port scans and floods from flow records** (N4). A shipped `network`
   pack counts distinct destination ports per source and connections per
   port. Only flows that prove the source address (a completed TCP
   handshake, or a UDP reply) can lead to a ban proposal. Unproven flows,
   which an attacker can spoof, are capped at `ask` by policy.
3. **Virtual patches for the WAF the operator already runs** (N5–N7). A
   data-only `waf:` pack section, seeded from CrowdSec's MIT virtual-patch
   rules, is backtested by warden and exported as a CRS plugin for Coraza
   or as Suricata rules. warden never evaluates a request.

Everything is off by default. Every pack ships in monitor; a monitor WAF
export logs and never denies.

Hosts without Suricata or Zeek get nothing from this plan.
[Open questions](#open-questions) names the lighter fallback.

## What warden has today

Code facts checked on origin/main (5e463e4, 2026-11-19).

- `parser.json` maps any JSON line: route by tag/ident, one `kind` per
  instance, dotted field paths, `match` on a path's value, up to 64 fields
  ([modules/parser/json/json.go:27-43](../modules/parser/json/json.go)).
  One instance per Suricata `event_type` is enough to parse EVE.
- `source.file` tails one path, handles rename and copytruncate rotation,
  and has no glob
  ([modules/source/file/file.go:3-4](../modules/source/file/file.go)).
  Lines over 64 KiB are cut and counted
  ([failure-modes.md](failure-modes.md)).
- `model.Event` has `SrcIP` but no destination address, destination port
  or protocol field ([pkg/model/model.go:27-35](../pkg/model/model.go)).
  The well-known `port` field holds the client's *source* port in
  `parser.sshd` ([modules/parser/sshd/sshd.go:99](../modules/parser/sshd/sshd.go)),
  so it can't be reused for a destination port. There is no `net.*` kind
  ([pkg/model/kinds.go](../pkg/model/kinds.go)).
- Threshold `value_count` with `distinct:` counts distinct values per
  `group_by` key
  ([modules/detector/threshold/threshold.go:44-50](../modules/detector/threshold/threshold.go)),
  as `rules/ssh.yaml` does for users. A port-scan rule can be written
  today once a destination-port field exists. `propose.target` defaults
  to the first `group_by` field
  ([threshold.go:409-411](../modules/detector/threshold/threshold.go)),
  so a rule grouped by port must not propose `block_ip`.
- Policy step 4c denies bans of CDN/WAF edges that `enricher.cdncheck`
  tags ([internal/policy/policy.go:222](../internal/policy/policy.go)).
  A private load-balancer address is not tagged.
- Pack sections registered today: `threshold`, `pathprobe`, `ua_classes`,
  `yara`. `yara` is a data-only section with an `Install` hook and no
  detector ([internal/packs/section/section.go:46-60](../internal/packs/section/section.go)),
  the precedent for `waf:`.
- `auditor.listeners` reads `/proc/net/tcp{,6}` LISTEN sockets and reports
  address and port only, with no process and no UDP
  ([modules/auditor/listeners/listeners.go:44](../modules/auditor/listeners/listeners.go)).
- The daemon runs as `warden` with groups `adm systemd-journal`, no
  capabilities and no `AF_NETLINK`
  ([deploy/systemd/warden.service](../deploy/systemd/warden.service)).
  Reading files Suricata or Zeek write needs only a readable path.
- `go list -deps ./internal/core | grep warden/modules` → no output
  (2026-11-19).

Outside facts, checked 2026-11-19.

- Suricata 8.0.8 (2026-10-29) is current; 7.x is end of life. GPL-2.0.
  warden reads its output and links none of its code.
  EVE records carry `timestamp`, `flow_id`, `event_type`, `src_ip`,
  `src_port`, `dest_ip`, `dest_port`, `proto`, `app_proto`. Alerts add
  `alert.signature_id`, `signature`, `category`, `severity`. Community ID
  is off by default. Threaded output writes `eve.N.json` per thread.
  <https://docs.suricata.io/en/latest/output/eve/eve-json-format.html>,
  <https://docs.suricata.io/en/latest/output/eve/eve-json-output.html>
- Zeek 9.0.1 (2026-10-26) is the LTS; BSD licence. Logs are TSV unless
  `policy/tuning/json-logs` is loaded. `conn.log` has `id.orig_h/p`,
  `id.resp_h/p`, `proto`, `service`, `conn_state`; `ts` is epoch seconds.
  Community ID logging is opt-in.
  <https://docs.zeek.org/en/master/log-formats.html>
- Community ID v1 is a seeded SHA-1 over the ordered 5-tuple; the spec
  (BSD-3) ships test vectors. <https://github.com/corelight/community-id-spec>
- Coraza v3.8.1 (2026-10-02), Apache-2.0. coraza-spoa v0.9.1 (HAProxy)
  reloads rules on SIGHUP or with `-autoreload`; coraza-caddy v2.6.2 loads
  rules with `Include`; Caddy's `/load` skips an unchanged config unless
  forced; coraza-nginx is experimental; the Traefik wasm plugin's last
  release is 2024-10. <https://github.com/corazawaf/coraza>,
  <https://github.com/corazawaf/coraza-spoa>, <https://github.com/corazawaf/coraza-caddy>,
  <https://caddyserver.com/docs/api>
- OWASP CRS v4.30.0 (2026-10-02), LTS line 4.25.x; Apache-2.0. Plugins load
  as `*-config.conf`, `*-before.conf`, rules, `*-after.conf`.
  <https://coreruleset.org/docs/4-about-plugins/4-1-plugins/>
- CrowdSec's hub is MIT and carries 244 `vpatch-*` AppSec rules in its own
  YAML format (zones, match, transforms). CrowdSec evaluates them inline:
  the bouncer forwards each request to the AppSec component.
  <https://github.com/crowdsecurity/hub>,
  <https://docs.crowdsec.net/docs/next/appsec/rules_syntax>
- ET Open's licence by SID range could not be confirmed from an official
  page. warden does not redistribute ET rules, so this plan does not
  depend on it.

## N1: network event kinds, fields and Community ID

- New kinds in `pkg/model`: `net.flow`, `net.alert`, `net.anomaly`.
- New well-known fields: `src_port`, `dst_ip`, `dst_port`,
  `community_id`, `proven` (`yes` when the flow proves the source
  address, see N2/N3). `proto` and `service` already exist. `port` keeps
  its current meaning.
- `pkg/communityid`: Community ID v1 from a 5-tuple, used when the sensor
  didn't log one. No new dependency.
- Additive change to the plugin API; docs/rules.md "Fields" and "Event
  kinds" list them.

Failure modes: none new.

Tests: the spec's test vectors (TCP, UDP, ICMP, IPv6, seed); kinds and
fields round-trip through the store.

Proof: `go test ./pkg/communityid` passes the spec's vectors.

Files: `pkg/model/kinds.go`, `pkg/model/model.go` (if helpers), new
`pkg/communityid`, `docs/rules.md`.

## N2: Suricata EVE ingest

- A shipped config preset: `source.file` on `eve.json` plus `parser.json`
  instances for `alert` → `net.alert`, `anomaly` → `net.anomaly`, `flow`
  → `net.flow`. Fields: `src_ip`, `src_port`, `dst_ip`, `dst_port`,
  `proto`, `app_proto` → `service`, `flow_id`, `community_id`, alert
  signature, SID and severity.
- `proven` for a flow: TCP is `yes` when the flow saw both a SYN and an
  ACK from the client and packets to the client; UDP when packets went to
  the client. The exact EVE fields (`tcp.tcp_flags`, `flow.state`,
  `flow.pkts_toclient`) are checked against Suricata 8.0 when the phase
  starts. `parser.json` gets whatever small mapping helper this needs
  (a derived field from two paths); no Suricata-specific Go parser unless
  the mapping can't express it.
- H1 catalogue entry for Suricata: unit, `suricata.yaml`, the EVE path.
  `warden init` proposes the source (off, `mode: dryrun`) when it finds
  one. Threaded output (`eve.N.json`) gets one source per file, or a
  doctor finding that says to turn threading off.
- Untrusted text: alert signatures come from the operator's rules, but
  `http.hostname`, `tls.sni`, URLs and user agents in EVE are attacker
  data. They reach a model only through `pkg/llmsafe`.

Failure modes: EVE stops while the Suricata unit is active →
`warden_source_up{source}` 0 plus a `network` health line after
`stale_after` (default 10m); lines over 64 KiB → the existing
`truncated` counter; flow volume over the queue → the existing
`warden_records_dropped_total`. One new failure-modes.md row: "Suricata
running but EVE silent".

Tests: fixtures from Suricata 8.0 EVE (alert, anomaly, TCP flow with and
without handshake, UDP with and without reply); parser maps each field;
replay golden for a mixed EVE file.

Proof: `warden replay testdata/network/suricata-nmap.eve.json` shows
`net.flow` events with `proven: no` for SYN-only probes and `yes` for full
connections, and `net.alert` events with SIDs.

Files: `deploy/warden.example.yaml`, `catalogue/` (H1), `internal/setup`
(detection), `modules/parser/json` (only if a helper is needed),
`testdata/network/`, `internal/replay` goldens, `docs/install.md`,
`docs/failure-modes.md`.

## N3: Zeek JSON ingest

- Presets for `conn.log` → `net.flow`, `notice.log` → `net.alert`,
  `weird.log` → `net.anomaly`. `ts` (epoch float) needs a `time_format`
  for epoch seconds in `parser.json` if it has none.
- `proven` from `conn_state`: `SF`, `S1`, `S2`, `S3`, `RSTO`, `RSTR` are
  `yes`; `S0`, `REJ`, `SH`, `OTH` are `no`. UDP is `yes` when
  `resp_pkts > 0`.
- TSV logs are detected (first line `#separator`) and reported as a doctor
  finding naming the JSON policy to load, never guessed at.
- H1 catalogue entry for Zeek.

Failure modes: same shape as N2 ("Zeek running but logs silent"); TSV
detected → doctor finding.

Tests: fixtures per log and per `conn_state`; TSV line rejected with the
finding; replay golden.

Proof: `warden replay testdata/network/zeek-conn.json` shows the same
`proven` split as N2's fixture for the same scan.

Files: `deploy/warden.example.yaml`, `catalogue/`, `modules/parser/json`
(epoch time, if missing), `testdata/network/`, `docs/install.md`,
`docs/failure-modes.md`.

## N4: the `network` pack and the spoofing guard

- A shipped `network` pack in **monitor**:
  - `port-scan`: `value_count`, `distinct: dst_port`, `group_by: src_ip`,
    `proven: yes` only, proposes `block_ip`.
  - `closed-port-sweep`: the same over `proven: no` flows. It proposes
    `block_ip`, and policy caps it at `ask` (below).
  - `port-flood`: `event_count`, `group_by: dst_port`, alert only, no
    proposal (its target would be a port).
  - `ids-alert-high`: a `net.alert` with severity 1 proposes `block_ip`;
    lower severities are evidence only.
- **Policy cap, hardcoded:** a proposal whose evidence includes a
  `net.*` event with `proven: no` is decided `ask` at most, whatever the
  pack mode or policy rules say. A spoofed SYN or UDP sweep "from" the
  operator's resolver or upstream can't ban it. Listed under "Keep
  hardcoded" in the extensibility map.
- **Exclusions:** `selfscan` traffic (I14), never-touch, benign
  warninglists (existing policy step 5), CDN edges (step 4c). The pack's
  docs tell operators behind a load balancer to put its range in
  never-touch: at L4, `SRC=` is the balancer, and `trusted_proxies` does
  not apply.
- **Correlation:** `net.alert` and `net.flow` join incidents on the same
  source address; `community_id` and `flow_id` are kept in evidence so the
  dashboard can link the Suricata alert to the web request.
- `auditor.listeners` context: a flow to a port with no listener is
  labelled `closed_port` (shared reader, no new privilege).

Failure modes: none new beyond N2/N3; the policy cap's `ask` decisions
carry a reason string like EdgeReason.

Tests: a spoofed SYN sweep fixture produces no `auto` decision even with
the pack promoted and a matching policy rule; a full-handshake scan
produces one proposal; selfscan and never-touch excluded; `rules test
--fixtures` and `rules coverage` pass.

Proof: in `make vm-lab`, `nmap -sT` against the VM produces one
`port-scan` proposal in monitor; `nmap -sS -S <never-touch addr>` with a
spoofed source produces at most an `ask`, logged with the cap reason.

Files: `packs/network.yaml` (or `rules/network.yaml`), `internal/policy`,
`modules/auditor/listeners`, `docs/rules.md`, `docs/policy.md`,
`docs/extensibility-map.md`.

## N5: the `waf:` pack section and SecLang export

- A data-only `waf:` section, registered like `yara`. Each rule: `id`,
  `refs` (CVE, CrowdSec vpatch name), targets (method, path, args, a named
  header, user agent), RE2 or literal operators with transforms
  (lowercase, url-decode), and `action` resolved from the pack mode.
- `warden rules import crowdsec-vpatch DIR`: an offline converter, like
  Sigma import, from CrowdSec AppSec YAML to `waf:` rules. What it can't
  convert is reported with the reason. Licence (MIT) and source go in
  `moduleDataNotes` and in this plan.
- `warden waf export --format seclang [--out FILE]`: writes a CRS plugin,
  `warden-before.conf`, with a reserved rule-ID range. A pack in monitor
  exports `pass,log`; a promoted pack exports `deny,status:403`. The
  operator `Include`s the file and reloads the proxy. warden never writes
  into the proxy's config or reloads it.
- docs/install.md: Coraza with Caddy and with HAProxy (coraza-spoa), and
  the Caddy reload gotcha (`/load` with `Cache-Control: must-revalidate`
  or `caddy reload --force`).

Failure modes: none at runtime (an export is a command). A rule warden
can't express in SecLang fails the export with the rule ID.

Tests: section validation (RE2 only, target names, ID range); converter
fixtures from a pinned hub commit; export golden; the exported file
loads in Coraza in a test that runs only under `make itest` (Coraza is
used as a binary or in a container, never imported into warden).

Proof: `make itest` starts coraza-spoa with the exported file and the
`crs-attack` corpus subset the pack claims is blocked (when promoted) or
logged (in monitor).

Files: new `internal/waf` (section, export), `cmd/warden` (`waf export`,
`rules import crowdsec-vpatch`), `cmd/warden/modules.go`
(`moduleDataNotes`), `packs/vpatch-*.yaml`, `docs/rules.md`,
`docs/install.md`.

## N6: WAF backtest

- `warden rules test --pack F --since 7d` evaluates `waf:` rules over
  stored `http.req` events, and `--fixtures` over pack fixtures; `rules
  coverage` reports them.
- warden's evaluator matches only what access logs record (method, path,
  query, user agent). Rules on bodies or other headers are reported as
  "not backtestable from logs" rather than counted as passing.
- Backtest against the CRS attack and near-miss corpora (#47): hits on
  `crs-nearmiss` are false positives and fail the pack's test.

Failure modes: none new.

Tests: evaluator parity with the SecLang export on the targets both
support (the same fixtures run through Coraza under `make itest`);
not-backtestable rules reported.

Proof: `warden rules test --pack packs/vpatch-sample.yaml --fixtures`
and a run over the CRS corpora report hits, misses and
not-backtestable rules.

Files: `internal/waf` (evaluator), `cmd/warden` (rules test wiring),
`internal/packs`, `docs/rules.md`.

## N7: Suricata rule export

- `warden waf export --format suricata`: `http.*` keyword rules in a
  `warden.rules` file with a reserved SID range, for hosts that run
  Suricata but no proxy WAF. Monitor and promoted packs both export
  `alert`: Suricata stays a passive IDS here, never IPS.
- Alerts come back through N2 as `net.alert`, tagged with the pack ID, so
  a promoted `waf:` pack plus N4's `ids-alert-high` turns a match into a
  ban proposal through policy.
- Rules that need a body or a header Suricata doesn't parse are skipped
  with the reason.

Failure modes: none at runtime.

Tests: export golden; `suricata -T` on the file in `make itest`.

Proof: in `make vm-lab` with Suricata, a request from the CRS corpus
raises an alert with a warden SID, which arrives as `net.alert` and opens
an incident.

Files: `internal/waf` (export), `docs/rules.md`, `docs/install.md`.

## Invariants

- **Out of the traffic path.** Suricata runs as a passive IDS; Coraza
  runs in the operator's proxy. warden reads files and writes export files
  the operator includes. Nothing warden runs evaluates a live request.
- **No cgo, no outside Go libraries in the daemon.** EVE and Zeek are
  read as JSON. Coraza and Suricata run as binaries in tests only.
- **Safe defaults.** Sources off; packs in monitor; monitor WAF exports
  log only; Suricata exports alert only. Only an operator promotes.
- **Never-touch in both processes.** No new target kind; `block_ip` keeps
  both checks. The `proven: no` cap adds a policy-side guard.
- **Backpressure.** Flow volume goes through the existing drop-and-count
  queue; a silent sensor is a health line.
- **The LLM is advisory.** EVE text fields reach a model only through
  `pkg/llmsafe`.
- **Licences.** CrowdSec hub MIT (attribution in `moduleDataNotes`), CRS
  Apache-2.0 (corpus only), Community ID spec BSD-3. ET Open is not
  redistributed.
- **Outbound data:** none. No module here sends anything off the host.

## Alternatives considered

- **Log lines only (strategy A).** The operator adds an nft
  `ct state new … log` rule; kernel lines reach the daemon through
  journald `kernel: true` and a `parser.regex` pattern set. It works on
  hosts without Suricata and needs no privilege. Not chosen as the main
  path: kernel logging is lossy and rate-limited, carries no protocol
  data, and needs careful handling of handshake proof. It stays the
  candidate fallback for hosts without a sensor (open question below).
- **Own the telemetry (strategy B).** The enforcer adds a log chain, a
  privileged reader (K3's `warden sensor` or a new unit) reads
  NFLOG/conntrack over netlink, and a job pushes WAF rules and reloads
  the proxy. Lost: it needs an ADR 0002/0009 amendment and a new ADR for
  a job that acts on another service (ADR 0006 says jobs never act). It
  waits on ADR 0009 and G8 (v0.9), and it makes warden responsible for
  proxy outages.
- **An inline WAF in warden.** Rejected in ADR 0008 and the rule-packs
  plan; unchanged.

## Order and milestones

| Phase | Issue | What | Needs | Milestone |
|---|---|---|---|---|
| **N1** | #286 | net kinds, fields, Community ID | — | v0.6 Coverage and posture |
| **N2** | #287 | Suricata EVE ingest | N1; H1 (#148) for the catalogue entry | v0.6 Coverage and posture |
| **N3** | #288 | Zeek JSON ingest | N1; H1 (#148) | v0.6 Coverage and posture |
| **N4** | #289 | `network` pack, `proven` policy cap | N2 or N3; I14 (#67) for `selfscan` | v0.6 Coverage and posture |
| **N5** | #290 | `waf:` section, CrowdSec import, SecLang export | — | v0.7 Runtime exploits |
| **N6** | #291 | WAF backtest | N5 | v0.7 Runtime exploits |
| **N7** | #292 | Suricata rule export | N5, N2 | v0.7 Runtime exploits |

N2 and N3 can run in parallel after N1. N5 is independent of N1–N4.
If v0.6 has to shrink, N1, N2 and N4 matter most.

## Gates (recheck when the phase starts)

- N2: Suricata EVE `flow` fields for handshake proof, on the current
  8.0.x release.
- N3: Zeek `conn_state` values and JSON policy name on the current LTS.
- N5: CrowdSec hub licence (MIT) and the pinned commit; CRS version for
  the plugin layout.
- N7: Suricata `http.*` keyword set on the current release.

## Open questions

- **Hosts without Suricata or Zeek?** This plan gives them nothing. The
  lightest fallback is strategy A's kernel-log path with the same
  `proven` cap. Shape it on its own if operators ask; NFLOG in K3's
  sensor is the heavier option.
- **Flow volume in the store.** Every `net.flow` is stored like any
  event. On a busy host that may be too much. This plan assumes N2
  measures it on a replayed busy corpus and, if needed, adds a
  per-kind retention or a "don't store, detect only" option for
  `net.flow`.
- **Pushing exports to the proxy.** A job that writes the file and
  reloads coraza-spoa or Caddy would save a manual step, but it acts on
  another service. Not planned; it needs an ADR.
- **Seed content.** Which CrowdSec vpatch rules ship as a sample pack
  (the ones with KEV CVEs?) is decided in N5.
