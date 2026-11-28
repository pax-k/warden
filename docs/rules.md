# Writing rules

Detection rules are YAML. They live in `rules/*.yaml` (the `rule_files` of
`detector.threshold`), in rule packs under `threshold:` (see
[rule-packs-plan.md](rule-packs-plan.md)), or come from approved drafts. The
vocabulary follows [Sigma correlation rules](https://sigmahq.io/docs/meta/correlations.html),
so rules translate to and from Sigma with little change.

## Drafts

A draft (written in the dashboard or by the chat agent) is simulated against
stored events and waits for review. Approving it loads it in **monitor
mode**: policy decides as usual, but nothing is executed and nobody is paged.
When the simulation and a few days of monitor look right, promote it:

```bash
warden ctl rules promote DRAFT_ID           # enforce
warden ctl rules promote --monitor DRAFT_ID # back to monitor
```

or use **Promote** on the rule's row on the Rules page. A draft may not set
`labels` (the operator adds them after review), and a draft that proposes a
ban must target `src_ip`: `propose.target: src_ip`, or `group_by` with
`src_ip` first. A rule file placed in `rules.d` by hand, with no approved
draft behind it, also runs in monitor.

A draft is one threshold rule, as above, or one entry of another pack
section that allows drafts, written under its key:

```yaml
<section>:
  - id: my-rule
    ...
```

The section checks the entry and builds its detector, and the simulation,
review and monitor mode are the same.

## Fields

| Field | Meaning |
|---|---|
| `id` | Lowercase, unique across every rule source. |
| `description` | One sentence. |
| `type` | `event_count`, `value_count`, `temporal`, `temporal_ordered` or `match`. Optional: derived from the other fields (see [aliases](#older-form)). |
| `match` | `{field: glob}`; all must match. `*` spans any characters (including `/`), `?` one character, `[...]` a class, `a\|b` either alternative. |
| `when` | Optional [expr-lang](https://expr-lang.org) condition, e.g. `user != "git" && fields["geo.country"] in ["CN", "RU"]`. |
| `lang` | The language of `when`: `expr` (the default). A module can register another; an unknown `lang` fails the rule at load. |
| `rules` | For `temporal` / `temporal_ordered`: ids of `match` rules, the steps. |
| `group_by` | Field, or list of fields, forming the correlation key: `src_ip` or `[src_ip, user]`. |
| `distinct` | `value_count`: the field whose distinct values are counted. |
| `count` | `event_count` / `value_count`: fire at this many. `temporal_ordered`: events needed for the first step (default 1). |
| `timespan` | Window, e.g. `10m` (`window` is the same). |
| `severity` | `info`, `low`, `medium`, `high`, `critical`. |
| `propose` | `{kind: block_ip, target: src_ip, ttl: 1h}`. Omit to alert only. `target` defaults to the first `group_by` field; `ttl: 0` lets policy escalation choose. |
| `labels` | See [labels](#labels). |

Fields available to `match`, `when` and `group_by`: `kind`, `src_ip`, `user`,
`source` (and, in `when` only, `raw`: the original log line, untrusted text),
and whatever the parser sets (`service`, `status`, `path`, `method`,
`ua`, `ua_class`, with GeoIP on `geo.country`, `geo.asn`, `geo.org`,
`geo.hosting`, `geo.provider`, with the intel enrichers `intel.lists`,
`intel.confidence`, `intel.count` (independent providers listing the address),
`intel.benign`, `net.anon` (`tor` for a Tor exit), and with `enricher.cdncheck` `cdn.kind`
(`waf`, `cdn`, `cloud`) and `cdn.provider`). Findings sent by EDR or SIEM
integrations are events of kind `integration.finding` with `title`,
`severity`, `integration` (the key name) and, when given, `host`, `ref`,
`src_ip` and `user`; see [install.md](install.md#integrations-soar-edr-and-siem-with-scoped-keys). Lines from a container (`source.journald` with `containers`) also carry
`container` (its name) and `image`. In `when`, a field with a dot or dash in its name is read as
`fields["geo.country"]`; the others are also available by name (`status`).

### Event kinds

Every event kind is declared once, in `pkg/model/kinds.go`, with the module
that emits it and its usual fields: `auth.fail`, `auth.ok`,
`auth.invalid_user`, `auth.preauth_disconnect` (parser.sshd), `http.req`
(parser.nginx, and parser.json or parser.regex mapped onto it),
`integration.finding`, `service.fault` (parser.fault, below), `file.yara`
(`warden scan`, see [YARA rules](#yara-rules)), `host.harden` (`warden
harden` apply, failure or rollback, with `result`), and
`proc.exec` (parser.auditd, see [Exec auditing](#exec-auditing)). `derived.*` is kept for events warden derives from others, and
`custom.*` is yours. `parser.regex` and `parser.json` refuse any other kind.

### Exec auditing

`proc.exec` events come from `parser.auditd` (see
[install.md](install.md#exec-auditing)), with `exe`, `argv`, `cwd`, `uid`, `auid`,
`pid`, `ppid`, `comm`, `parent_comm` and `audit_key`, and `user`. `argv` is
the process's own text: match it in `when` (`fields["argv"] matches ...`),
never trust it. `rules/exec.yaml` matches `audit_key: warden-exec`, so execs
recorded by other audit rules on the host never alert. They have no
`src_ip`, so rules on them alert and never ban.

### Service faults

`parser.fault` turns crashes into `service.fault` events, whatever the
runtime. These events have no `src_ip`, so rules on them alert and never
ban. The fields are `fault` (`segv`, `abort`, `core`, `oom`, `memlimit`,
`jvm-fatal`, `restart`, `signal`), `comm` (the program, always set), `unit`,
`pid`, `uid`, `signal`, `origin` (`kernel`, `systemd-coredump`, `systemd`,
`nginx`, `php-fpm`, `php`, `jvm`), `pool` (PHP-FPM), `uptime` (seconds the
PHP-FPM child ran, from `after N seconds from start`) and `planned` (`true`
for an operator's `systemctl restart`). It reads:

| Origin | Example line |
|---|---|
| kernel | `nginx[5678]: segfault at 0 ip … error 4 in nginx[…]`, `traps: … general protection`, `Out of memory: Killed process 5678 (php-fpm8.2)` |
| systemd-coredump | `Process 5678 (java) of user 998 dumped core.` (the journal's `COREDUMP_*` fields when there) |
| systemd (PID 1) | `jira.service: Main process exited, code=dumped, status=11/SEGV`, `… Scheduled restart job …`, `Stopping nginx.service …` (planned) |
| nginx error log | `[alert] 1234#0: worker process 5678 exited on signal 11` |
| PHP-FPM log | `WARNING: [pool www] child 5678 exited on signal 11 (SIGSEGV …)` |
| PHP error log | `PHP Fatal error:  Allowed memory size of … exhausted` |
| JVM | `# A fatal error has been detected by the Java Runtime Environment` |

From the journal, records are tagged `fault` only when journald itself says
they come from the kernel, from `systemd-coredump` running as root, or from
PID 1, so `logger -t kernel …` can't make one. From files, the source's
`tag: fault` decides. A user who can write to those files can make a fault
event, which costs an alert. `rules/faults.yaml` ships
`service-crash-loop`: 5 unplanned faults of one program in 10 minutes, high,
alert only.

### Logs in other formats

Two parsers take their format from config, so a log warden has no parser for
needs no code:

- `parser.json` reads one JSON object per line. `src_ip`, `user` and `time`
  are paths (`request.remote_ip`), `fields` maps field names to paths, `static`
  sets fixed fields, and `match` keeps only objects with a given value. A
  number in a path indexes an array; an array at the end gives its first
  element.
- `parser.regex` matches `patterns` in order, first match wins. Captures named
  `src_ip`, `user` and `time` fill those event fields, other captures become
  fields, and `fields` sets fixed ones. `syslog: true` strips a syslog header
  first.

Both route records by source `tags` or journald `idents` (pair `idents` with
`comms`: any local user can set an identifier). A line whose `src_ip` is not an
address is dropped and counted, never attributed. For `http.req`, `path` is
filled from `uri` the way parser.nginx does it, so path-probe patterns and
http rules work unchanged. See `packs/examples/example-caddy-json.yaml` and
`example-app-regex.yaml`.

`detector.pathprobe` can score another kind: `kind`, `fields: {path, uri,
status}`, `key` (default `src_ip`) and `labels` are config. It proposes a ban
only when the key is `src_ip`.

## Types

**event_count**: `count` matching events per key within the timespan.

```yaml
- id: ssh-bruteforce
  type: event_count
  match: { kind: auth.fail, service: ssh }
  group_by: src_ip
  count: 5
  timespan: 10m
  severity: high
  propose: { kind: block_ip }
```

**value_count**: `count` distinct values of `distinct` per key.

```yaml
- id: ssh-invalid-user-spray
  type: value_count
  match: { kind: auth.invalid_user, service: ssh }
  group_by: src_ip
  distinct: user
  count: 4
  timespan: 30m
```

**match**: a building block other rules reference. It never fires on its
own and takes only `id`, `description`, `match` and `when`. References
resolve within the same rule-file set or the same pack.

**temporal_ordered**: the steps happen in order for one key, each within the
timespan of the previous one. The first step needs `count` events.

```yaml
- { id: ssh-auth-fail, type: match, match: { kind: auth.fail, service: ssh } }
- { id: ssh-auth-ok,   type: match, match: { kind: auth.ok,   service: ssh } }
- id: ssh-login-after-failures
  type: temporal_ordered
  rules: [ssh-auth-fail, ssh-auth-ok]
  group_by: src_ip
  count: 5
  timespan: 30m
  severity: critical
```

**temporal**: every step is seen for one key within the timespan, in any
order.

After firing, a rule resets that key and does not fire again for it within
the same timespan.

## Baselines

`detector.baseline` learns this host's usual minute-by-minute traffic and
signals what per-address rules can't see: a distributed password spray,
where many addresses each stay under `ssh-bruteforce`'s count and only the
host-wide numbers move. It is configured, not a rule file, and it starts in
monitor: its signals are recorded and grouped into incidents, but nobody is
paged and the analyst is not called until you set `mode: enforce`. It never
proposes a ban; a host-wide anomaly has no single address to block.

| Rule | Fires when (after `warmup`, at most once per `cooldown`) |
|---|---|
| `baseline-host-auth-fail` | failed logins in a minute are above the forecast range |
| `baseline-host-auth-fail-sources` | distinct sources of failed logins are above their range |
| `baseline-host-http-4xx` | 4xx responses **and** their share of requests are both above range, so a busy but normal hour does not fire |
| `baseline-source-rate` | one source is busier than its own last two hours (low) |
| `baseline-account-fails` | one account fails more than its own last two hours (low) |
| `baseline-account-new-source` | an account with 10 or more logins logs in from a source it hasn't used (low; medium at an hour it doesn't usually log in) |

The range comes from a `Forecaster`. The default is pure Go: an exponentially
weighted mean, plus or minus `k` robust standard deviations (the median
absolute deviation), with a floor so a quiet host doesn't flag a single
event. Points under `min_value` never signal. Requests in all and per service
are kept as series too, without signals, for `warden eval`. The host-wide
series and the account profiles are saved every 10 minutes and at shutdown,
so a restart keeps the warm baseline. The minutes the daemon was down are
not counted as quiet. An event dated more than two minutes ahead of the
clock counts in the current minute and is counted
(`warden_detector_future_events_total`), so one future-dated line can't
fill the history with quiet minutes.

## Files × traffic

`detector.filetraffic` ties the files `warden scan` flags
([YARA rules](#yara-rules)) to the web requests around them. Like the
baselines, it is configured, not a rule file, and it starts in monitor: the
bans it proposes are dry runs until you set `mode: enforce`.

| Rule | Fires when | Key, action |
|---|---|---|
| `file-request-flagged` | a request names a flagged file: the file's path ends with the request path (at least its folder and name), or the request is the name of a file directly in one of `webroots`. Once per source and file every 10 minutes | the requester, `block_ip` |
| `upload-then-flagged` | a POST to an upload endpoint (a path containing one of `upload_paths`, answered 2xx or 3xx), then a file flagged in an upload dir (`upload_dirs`) whose modification time is within `window` after the POST (or up to a minute before its log line, which is written when the upload ends) | the uploader, `block_ip` |

Both are critical, with confidence 3 and ATT&CK T1505.003 (web shell).
The scan may run hours after the upload: the file's mtime dates it, so the
detector keeps upload POSTs for 48 hours and flagged files for 30 days, in
the state table, across restarts. A request for a file that only shares a
folder name and file name with a flagged one, under another path, does not
match.

## Labels

```yaml
labels: { confidence: 3, spoofable: 0, attack: [T1110.001, T1078], attack_version: v19 }
```

- `confidence` 0–3: how sure a match is malicious (3: almost never benign).
- `spoofable` 0–3: how easily the source address could be forged. Anything
  over a completed TCP handshake (SSH, HTTP) is 0; UDP or header-derived
  addresses are higher.
- `attack`: MITRE ATT&CK technique ids, with `attack_version` naming the
  ATT&CK release they come from.
- `cve`: the CVE ids a request probed for. Path-probe patterns set it per
  pattern (see [CVE path packs](#cve-path-packs-from-nuclei-templates)).

Labels travel with signals, proposals and incidents (merged: highest
confidence and spoofability, union of techniques), appear in the evidence the
analyst reads, and can be matched by policy:

```yaml
policy:
  rules:
    - match: { kind: block_ip, spoofable: ">=2" }
      decide: ask
    - match: { kind: block_ip, by: "rule:*", confidence: ">=3" }
      decide: auto
    - match: { kind: block_ip, attack: "T1595*" }   # glob over technique ids
      decide: auto
```

`confidence` and `spoofable` take `>=`, `<=`, `>`, `<`, `=` or a plain number.
A proposal without labels matches no rule that has a label condition. Every
policy matcher and the order of checks are in [policy.md](policy.md).

## Tests

A pack or rule file can carry samples it must handle, so it proves it still
catches the attack it was written for, on any host, with no history:

```yaml
tests:
  - name: guessed password
    log_type: sshd              # parser tag: sshd, nginx
    log: |                      # inline lines, or log_file: relative to this file
      Nov 18 10:02:00 web1 sshd[1301]: Failed password for root from 10.0.0.5 port 50001 ssh2
      …
      Nov 18 10:02:08 web1 sshd[1303]: Accepted password for root from 10.0.0.5 port 50003 ssh2
    expect:
      rules: { ssh-bruteforce: 1, ssh-login-after-failures: 1 }  # signals per rule
      incidents: 1                                              # optional
      keys: ["src_ip:10.0.0.5"]                                 # optional
```

- `expect.rules` counts signals per rule (Sigma's `match_count`). A rule of
  the file that is not listed must not fire, so negative samples are
  `rules: {}`.
- Samples go through the parsers and only this file's rules, offline:
  `warden rules test --pack FILE --fixtures` (no config or daemon needed).
- `--generate` writes what the rules produced into each test's `expect:`,
  leaving the rest of the file as it is. Review the diff before committing.
- A pack in a rules directory runs its tests every time it loads. A pack that
  fails them is not loaded; on a reload the running set stays.
- `warden rules coverage` lists every rule with the number of tests that make
  it fire (`--strict` exits non-zero when one has none). `go test` runs the
  tests of every built-in pack, default rule file and example pack, and
  requires every rule to have one.
- `fields:` on a test sets fields on every parsed event, standing in for
  enrichers (`fields: { intel.lists: spamhaus-drop }`), which tests do not run.
- `parser: {module: parser.json, config: {…}}` on a test sends its samples
  through that parser alone, built with that config, so a pack for a
  config-driven format tests the parser setup it relies on.
- Samples are capped at 50,000 lines or 4 MiB per test.

`make corpus` regenerates `testdata/corpus/`, real traffic the default rules
are checked against, attack and benign apart:

| File | Traffic | `go test` expects |
|---|---|---|
| `nuclei-nginx.log.gz` | Nuclei templates against a stock nginx | a block proposal within 5 requests |
| `crs-attack.log.gz` | OWASP CRS regression attacks (query, body, header payloads) | a block proposal within 20 requests |
| `crs-nearmiss.log.gz` | CRS requests a WAF must let through | no block within the first 100 requests |
| `benign-wordpress.log.gz` | a crawl of a fresh WordPress (pages, feeds, sitemaps, REST API, login page and assets) | no signal at all |

A rule change that fires on the benign crawl fails the build: that is the
false-positive check.

Path-probe patterns of weight 1 name software a site may really run
(`/wp-login.php`, `/wp-admin`, `/xmlrpc.php`, `/cgi-bin/`). They count only when
the server answered 4xx/5xx or the status is unknown, so visiting the login
page of a real WordPress is not a probe. Weight 2 and 3 patterns count
whatever the status.

## Pack sections

A rule pack is a `pack:` header, `tests:`, and sections. Each section
belongs to the engine that registered it: `threshold:` (this page's rules),
`pathprobe:` (path patterns, scored per pack), `ua_classes:` (User-Agent
classes, data rather than rules) and `yara:` (file rules for `warden scan`,
below). Fixtures, the backtest on load,
`warden rules coverage` and monitor → promote work the same for every
section. A key no engine registered fails the pack as an unknown section.

`ua_classes:` in your own pack puts your classes ahead of the built-in ones
(scanner, tool, bot, browser), so `ua_class` on access-log events can name
them. Removing the pack removes them again. The built-in names (and `empty`,
`other`) are reserved: shipped rules match on them, so a pack can't redefine
them.

```yaml
pack: { id: our-monitoring, version: 1 }
ua_classes:
  - name: monitor          # lower-case letters, digits and '-'
    markers: ["uptimerobot", "pingdom"]   # case-insensitive substrings, 3+ characters
```

### YARA rules

A `yara:` section holds YARA source for `warden scan`
([install.md](install.md#yara-file-scanning)). The engine is
[yargo](https://github.com/sansecio/yargo), a pure-Go YARA subset: text,
hex and regex strings, the usual modifiers and conditions, and no modules
(`pe`, `elf`, `math`, `hash`). The pack is refused when yargo can't parse
or compile a rule, or would never match one. `warden rules check FILE`
shows why.

```yaml
pack: { id: our-webshells, version: 1 }   # starts in monitor
yara:
  author: Example Ltd      # for rules without meta.author
  license: MIT             # for rules without meta.license
  source: |
    rule php_eval_post {
      meta:
        description = "eval of request input"
        severity = "high"          # info | low | medium | high (default) | critical
      strings:
        $a = /eval\s*\(\s*\$_POST\s*\[/
      condition:
        $a
    }
  tests:                   # run whenever the pack loads
    - name: a one-line shell
      content: '<?php eval($_POST["x"]); ?>'
      expect: [php_eval_post]          # YARA rule names; [] must match nothing
```

- `tests:` are file contents and the rules each must match. A sample that
  matches anything else fails the pack, on the host and in
  `warden rules test --pack FILE --fixtures`. A pack whose sections are
  all YARA needs no log `tests:` at the top level.
- Every rule needs an author and a licence, from its meta or the section.
  Both appear on every finding.
- A rule's id is the pack id and the rule name in lower case with `-` for
  `_`: `our-webshells-php-eval-post`. Two names that give the same id fail
  the pack.
- A pack holds up to 500 rules and 1 MiB of source.
- In monitor, the pack's findings are `info`; promoted, they get the rule's
  severity. `warden rules coverage` doesn't list YARA rules (their samples
  are checked on load).
- A YARA pack's backtest is the first nightly scan after the pack (or a new
  version of it) loads. It counts the pack's hits on the clean copies in
  `scan.clean_roots`, and on files that did not change since the scan
  before, which only the new rules could have flagged. A clean-copy hit is
  a false positive. An unchanged-file hit is either a false positive or an
  old infection the earlier rules missed: it is also a finding, so look at
  each one. Clean-copy hits never become findings. A run cut short by
  `scan.budget` records no backtest. The pack card on the Rules page,
  `warden ctl packs` and `GET /v1/packs/{id}/backtest` show the counts, per
  rule, with up to five paths. Check them before you promote the pack.
  Without a clean copy, the very first scan has nothing to compare with, so
  the backtest waits for the next one.
- **Drafts.** The chat agent (or you, on the Rules page) can draft one
  YARA rule as `yara: {author, license, source}`. yargo checks it as it
  checks a pack. The daemon never reads files, so instead of a replay the
  draft waits for a clean scan: on its next nightly run,
  `warden-scan.service` runs every pending YARA draft over `scan.roots`
  next to the packs. The draft then shows how many files it matched, and a
  few of them. Those matches are never findings or events. Approving it
  writes a pack of its own, named after the rule, to
  `/var/lib/warden/packs.d/` (`data_dir/packs.d`, loaded with
  `rules.dirs`), in monitor. Promoting it is yours. The chat agent has no
  tool that approves or promotes.
- The shipped pack is `warden-webshells` (`/usr/share/warden/packs/`):
  code that runs request input or decoded blobs, marker strings of known
  PHP shells, and miner pool configs. A stock WordPress tree raises nothing.
- **`engine: yr`.** A section with `engine: yr` runs with the YARA-X binary
  set in `scan.yr` instead of yargo, so it can use YARA-X's full syntax and
  its modules (`math`, `hash`, `elf`, …). The daemon never runs yr: it
  reads the rules' names and `meta:` (author, licence, description,
  severity) itself, and refuses `include`. yr compiles the source in the
  job; check it beforehand with `warden rules check --yr PATH FILE`. A yr
  section takes no `tests:` (they run in the daemon, with yargo), and a
  draft is always yargo. A `severity` meta that isn't one of warden's
  levels is ignored (the rule is `high`).

  ```yaml
  pack: { id: our-hashes, version: 1 }
  yara:
    engine: yr
    author: Example Ltd
    license: MIT
    source: |
      import "hash"
      rule known_shell {
        meta:
          description = "a file with a known webshell's sha256"
        condition:
          hash.sha256(0, filesize) == "<sha256>"
      }
  ```
- The curated packs `sigbase-webshells`, `rl-linux` and
  `bartblaze-webshells` use `engine: yr` ([install.md](install.md#the-yr-engine-and-the-curated-packs)).
  They are generated by `make yara-packs` from pinned commits of their
  sources, whose archives are checked against pinned sha256s; a rule whose
  `meta: license` is not its set's licence is left out. Don't edit them by
  hand. `make yara-packs` downloads each pinned archive, checks its sha256
  and runs `warden packs gen yara --source NAME --dir DIR --ref COMMIT
  --out FILE`, which reads the rules and never runs them.

## CVE path packs from Nuclei templates

`warden packs gen nuclei` turns the HTTP CVE templates of a nuclei-templates
release (ProjectDiscovery, MIT) into a path-probe pack. It reads templates and
never runs them:

```bash
curl -L https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.5.1.tar.gz | tar -xz
warden packs gen nuclei --templates nuclei-templates-10.5.1 --release v10.5.1 \
  --benign testdata/corpus/benign-wordpress.log.gz --out nuclei-cves.yaml
```

- Every template file is checked against the release's `templates-checksum.txt`.
- A template's literal paths (`{{BaseURL}}/…` paths and the request line of
  raw requests) are cut at the first other variable or `?` and lowercased.
- Paths are dropped when they are too generic (short, one segment without a
  file name, a common file such as `/index.html`, or an ordinary application
  path such as `/wp-admin/`), when they only carry a payload many templates
  share (`/etc/passwd`, OAST hosts, leading traversal, or a path claimed by
  more than three CVEs; the built-in traversal patterns cover those), and when
  they appear in the benign traffic given with `--benign`.
- Templates sharing a path become one pattern with all their CVE ids
  (`cve: [...]`) and template ids (`ref: [...]`). The weight is 2, or 3 when a
  template is tagged `kev`.
- The pack is `nuclei-cves`, version `MAJORMINORPATCH` of the release
  (v10.5.1 → 100501), `mode: monitor`, with three generated tests.

`detector.pathprobe` matches all patterns in one pass (Aho-Corasick; under
1 µs per request with 5,000 patterns). A pattern's CVE ids go into the
signal's and proposal's `labels.cve` and the incident's evidence. When a CVE
pattern matches the request path (not only its query string) and the status is
2xx, `<pack>-cve-probe-answered` fires as well: critical, notify only, once per
source and pattern per window.

With `enricher.cve`, evidence adds KEV and EPSS facts for those CVE ids
(`incident.exploits`), and policy rules can match `kev: true`.

## Importing Sigma rules

`warden rules import sigma PATH --out pack.yaml` converts Sigma detection and
correlation rules (a file or a directory) into a pack in monitor mode. It is
an offline converter, not a Sigma engine:

- **Log sources:** `category: webserver` (events of kind `http.req`) and
  `product: linux` with `service: sshd`, `auth` (events with `service: ssh`)
  or `syslog`.
- **Detection** becomes one `event_count` rule (count 1, per `src_ip`) whose
  `when` is the Sigma condition: selections (maps are and, lists are or),
  `and` / `or` / `not`, parentheses, `1 of x*`, `all of x*`, `… of them`;
  values compare case-insensitively, with wildcards; modifiers `contains`,
  `startswith`, `endswith`, `re` (RE2) and `all`. Level becomes severity,
  `attack.tXXXX` tags become ATT&CK labels. `--propose` makes detections
  propose `block_ip` (default: alert only).
- **Keyword searches** over access logs match the raw line, since every
  access-log line becomes an event. Over Linux logs they are not converted:
  warden keeps only the lines its parsers understand, so such a rule would
  never fire.
- **Field names** map through a built-in table (`cs-uri-stem` → `path`,
  `c-uri` / `cs-uri-query` → `uri`, `cs-method` → `method`, `sc-status` →
  `status`, `cs-user-agent` → `ua`, `c-ip` → `src_ip`, …); `--mapping
  FILE` adds or overrides names per log source (`{webserver: {sigma: warden}}`).
- **Correlation rules** become `event_count`, `value_count` (condition
  `field` → `distinct`), `temporal` or `temporal_ordered` rules;
  `condition: {gte: N}` or `{gt: N}`; `group-by`; `timespan`. The detections
  they reference become `match` building blocks, and still alert on their own
  (as `<id>-alert`) unless the correlation says `generate: false`.
- **Not converted, and reported with the reason:** other log sources,
  unmapped fields, other modifiers (`cidr`, `base64`, `windash`, …),
  aggregations in the condition, `timeframe`, other correlation operators.

Against SigmaHQ r2026-07-01, it converts 13 of the 20 generic webserver rules;
on the test corpora they catch the Nuclei and CRS scanners and raise nothing
on the benign WordPress crawl. Backtest an imported pack with `warden rules
test --pack` and add samples before promoting it.

## Older form

Rules written before v0.2 keep working: without `type`, `then:` makes a
`temporal_ordered` rule (`count` events, then one event matching
`then.match`), `distinct:` makes a `value_count` rule, and anything else is
`event_count`.

```yaml
- id: login-after-failures
  match: { kind: auth.fail }
  then: { match: { kind: auth.ok } }
  group_by: src_ip
  count: 5
  window: 30m
```
