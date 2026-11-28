# Plan: host coverage (what runs here, and what warden sees of it)

Status: scheduled in v0.6 Coverage and posture, approved with the
[v0.6 brief](milestones/v0.6-coverage.md) on 2026-11-28; see
[Order and milestones](#order-and-milestones). Replanned 2026-11-19: see
[MVP plan](mvp-plan.md).
Issues #148–#154, #281 (H8) and #51 (H9). Phases are marked H1…H9; H8 came from the
[console plan](console-plan.md) (2026-11-19). They build on R6 `warden init` profiles (#19),
G1 generic parsers (#128), G5 store roles (#132, merged in #143), G6 the
pack-section registry (#134), A1 the agent core (#105) and ADR 0006's one-shot
job runner (v0.5). ADR 0006 and ADR 0010 (A1) were accepted on 2026-11-19. They share
the dpkg and rpm reader with runtime-exploits E1a (#118).

## Question

An operator installs warden on a Debian server that runs nginx, Postfix,
MariaDB and Docker. Which of those does warden watch? Today nothing says.
Supported services are switched on by `warden init`; everything else is
silent, and the operator cannot tell "nothing happened" from "warden cannot
see it".

Can warden scan the host, find its services and their logs, and say what
is covered, what could be covered with config, and what is not covered?
And what should it do with logs it cannot parse?

## Short answer

1. **A service catalogue as data** (H1): for each known service, how to
   recognise it, where it logs, and what warden has for it. An unprivileged
   inventory matches the host against it.
2. **A coverage report** (H2): `warden services` gives each service one
   status (covered, off, parsed, unparsed, blind) with the reason and the
   fix. Log streams that match no service are listed too.
3. **Measure what does not parse** (H3): unparsed lines are counted per
   stream, and a few sanitised samples are kept.
4. **Three layers for unknown logs**, cheapest and safest first:
   a generic auth-failure pattern set in monitor (H4); template mining that
   shows the operator the main line shapes (H5); and parser drafts the
   agent writes from those templates, which the operator approves (H6).
5. **Root-only facts** in a one-shot job (H7): which process owns each port,
   which group would make a log readable, containers, and a Lynis run.

Native parsers are still written in Go where a service matters enough
(sshd, nginx, Postfix in H9, #51). The catalogue makes the rest visible, and
G1's `parser.regex` turns most of it into config.

## What warden has today

- `warden init` runs `setup.Detect`
  ([internal/setup/detect.go:70](../internal/setup/detect.go)). It checks two
  auth-log paths, hardcoded
  ([detect.go:67](../internal/setup/detect.go)), and the service logs in
  `catalogue/services.yaml`, falls back to the journal
  for sshd, lists non-loopback TCP ports
  ([detect.go:373](../internal/setup/detect.go)) and seeds never-touch. It does
  not look at systemd units, packages, `/var/log`, journal identifiers or
  service configs.
- `auditor.listeners` reports TCP ports on public addresses. Without root it
  cannot name the process behind a port.
- Every record no parser turns into an event adds one to a single counter,
  `warden_records_unparsed_total`
  ([internal/core/engine.go:608](../internal/core/engine.go)). It has no
  label, so the operator cannot see which stream is unparsed.
- `auditor.lynis` parses `/var/log/lynis-report.dat`. It runs Lynis only with
  `run: true` ([modules/auditor/lynis/lynis.go:79-83](../modules/auditor/lynis/lynis.go)),
  which the unprivileged daemon cannot do usefully. Otherwise a root cron job
  must write the report; a report older than `max_age` (8 days) is a finding
  ([lynis.go:95](../modules/auditor/lynis/lynis.go)). The module is commented
  out in `deploy/warden.example.yaml` and `init` never enables it.
- `parser.fault` (E2, #117) reads nginx and PHP-FPM worker crashes, OOM
  kills and core dumps as `service.fault` events
  ([modules/parser/fault/fault.go](../modules/parser/fault/fault.go)).
- `internal/drafts` validates, simulates and queues drafts for any pack
  section that declares a `section.Draft` (G6b, #195, closed). No parser
  section exists yet, so it cannot draft a parser.

## Debian services and what warden has for them

The first catalogue entries. Defaults are for Debian 12 and 13; each entry is
checked on the VM lab before it ships.

| Service | Where it logs by default | Today | Path to coverage |
|---|---|---|---|
| OpenSSH | journal `sshd` / `sshd-session`; `/var/log/auth.log` only with rsyslog, which Debian 12 no longer installs by default | covered | — |
| nginx | `/var/log/nginx/access.log`, `error.log` | access log covered; worker crashes in `error.log` read by `parser.fault` (E2) | other `error.log` lines |
| Apache | `/var/log/apache2/access.log` (`combined`), `other_vhosts_access.log` (`vhost_combined`) | `access.log` covered | `vhost_combined` puts `vhost:port` before the client address, which the combined parser ([modules/parser/nginx/nginx.go:49](../modules/parser/nginx/nginx.go)) does not expect: a G1 pattern |
| WordPress | the web server's access log | probes covered | a password guess on `wp-login.php` or `xmlrpc.php` returns 200, which the 4xx rules do not count: a rule gap to confirm in H2 |
| PHP-FPM | `/var/log/php8.x-fpm.log` | worker crashes read by `parser.fault` (E2, #117) | other lines: G1 pattern set |
| Postfix | journal `postfix/*` | not parsed | H9 (#51, SASL failures as `service: smtp`) |
| Dovecot | journal `dovecot` | not parsed | G1 pattern set |
| Exim | `/var/log/exim4/mainlog` | not parsed | G1 pattern set |
| sudo, su, other PAM services | journal `sudo`, `su`, `pam_unix` lines | not parsed | H4 (`rhost=` lines) |
| MariaDB / MySQL | journal `mariadbd` | not parsed | G1 pattern set; whether `Access denied` lines are logged depends on server settings: to check |
| PostgreSQL | `/var/log/postgresql/postgresql-N-main.log` | not parsed | G1 pattern set; the default `log_line_prefix` has no client address, so H2 reports it as blind until `%h` is added |
| Redis | `/var/log/redis/redis-server.log` | audit only (`auditor.listeners`) | failed `AUTH` is not logged; exposure is the useful check |
| Docker | journal `dockerd`; container logs under `/var/lib/docker/containers` (root only) | not read | R7 (#20), R8 (#21), H7 |
| vsftpd, ProFTPD | `/var/log/vsftpd.log`, `/var/log/proftpd/` | not parsed | G1 pattern set |
| BIND | journal `named` | not parsed | G1 pattern set |
| OpenVPN | journal `openvpn` | not parsed | G1 pattern set; WireGuard logs nothing by default |
| Webmin / Virtualmin | `/var/webmin/miniserv.log` and the journal | not parsed | G1 pattern set |
| HestiaCP, ISPConfig | their own logs, plus the web, mail and FTP services they manage | not parsed | catalogue entries that point at the managed services. cPanel and Plesk are not Debian panels; cPanel runs on RHEL-family and Ubuntu |
| UFW / nftables logging | kernel lines `[UFW BLOCK]` | not parsed | G1 pattern set (port-scan signal) |
| fail2ban | `/var/log/fail2ban.log` | not read | catalogue entry; warden runs alongside it, and its bans could be imported as a signal later |
| cron, systemd units | journal `CRON` | not parsed | I9 osquery (#54) for changes to crontabs and units |

## H1: service catalogue and host inventory

H1 extends `catalogue/services.yaml`, which R6 (#19, PR #191) shipped and installs to
`/usr/share/warden/catalogue/`. Today it has 5 entries (sshd, nginx, apache,
caddy, traefik) with the fields in `catalogue.Service`
([catalogue/profiles.go:63-73](../catalogue/profiles.go)): `name`, `profile`,
`tag`, `logs`, `units`, `packages`, `ports`, `json` and `hint`. H1 adds the
fields below to that schema and keeps the 5 entries loading unchanged; the
exact field names follow the existing ones. Packs may add entries through G6.
A target entry could look like this:

```yaml
services:
  - id: postfix
    name: Postfix
    match:                          # any one is enough; each match is a reason
      units: ["postfix.service", "postfix@*.service"]
      packages: [postfix]
      ports: [25, 465, 587]
    logs:
      - journal: { identifier: "postfix/*" }
      - file: /var/log/mail.log      # with rsyslog only
    parse:
      parser: parser.postfix         # a module, or a pattern set name
      status: planned                # native | pattern | planned | none
      issue: 51                      # H9
    kinds: [auth.fail]               # events the parser produces
    audits: [auditor.listeners]
    profile: postfix                 # R6 profile that turns it on
    notes: "SASL failures are auth.fail with service: smtp"
```

The inventory runs as the `warden` user, with the groups the unit grants
(`adm`, `systemd-journal`,
[internal/setup/system.go:162](../internal/setup/system.go)):

- running units: `systemctl list-units --type=service --state=running`;
- installed packages: through `internal/pkgdb` (dpkg and rpm; G7's
  `pkgmgr` interface later);
- journal streams seen in the last 24 hours: `journalctl -F SYSLOG_IDENTIFIER`
  and `-F _SYSTEMD_UNIT`, with counts;
- files under `/var/log` written in the last 7 days, and whether the warden
  user can read each one;
- log paths declared in service configs that are usually world-readable
  (`access_log` in `/etc/nginx`, `CustomLog` in `/etc/apache2`). Each entry
  names the config glob and the directive;
- non-loopback TCP and UDP listeners (the listeners auditor adds UDP).

One package, `internal/inventory`, holds the host facts. It exists already:
D6 (#157) put the platform facts in
[internal/inventory/platform.go](../internal/inventory/platform.go). E1a's
runtime inventory (#118) shipped elsewhere: `auditor.runtime`
(`modules/auditor/runtime`), the dpkg and rpm reader `internal/pkgdb`, and
the store in `internal/store/store_runtimes.go` with migration
`0014_runtime_inventory.sql`. H1 reads packages through `internal/pkgdb`
rather than parsing `/var/lib/dpkg/status` again. R6 reads the matches to
pick profiles, so R6's "log discovery as data" item is H1's catalogue. D6's
target profiles sit next to the catalogue in `/usr/share/warden/catalogue/`.

Rules:

- The inventory never writes config. R6 writes, with `--write`, in
  `mode: dryrun`.
- A check that fails (no `systemctl`, unreadable dpkg status) makes its facts
  `unknown`, not empty, and says why.
- No network.

Tests: table-driven matches against a fake `setup.System`; a Debian 12 and a
Debian 13 fixture tree with nginx, Postfix, MariaDB and Docker; on the VM
lab, the inventory finds each installed service with a reason.

## H2: `warden services`, the coverage report

`warden services` (and a dashboard page, and one line in `warden doctor`)
lists each matched service with one status:

| Status | Meaning | Fix shown |
|---|---|---|
| **covered** | its logs are read, parsed, and an enabled rule or pack uses the events | — |
| **off** | warden supports it, but the config does not read its logs | the profile or config snippet to add |
| **parsed** | events are produced, but no enabled rule uses them | the pack that would, or "no rules yet" |
| **unparsed** | its logs are read, or readable, but nothing parses them | the catalogue's path to coverage; H5 templates once they exist |
| **blind** | it runs, but no log was found, or warden cannot read it | the group or path to grant, or the setting to change (PostgreSQL `%h`) |

Two more sections:

- **Unclaimed streams**: journal identifiers and `/var/log` files with
  recent lines that match no catalogue entry, with line counts and the H3
  unparsed share.
- **Audits**: which auditors ran, when, and with what result, including
  whether Lynis is installed and how old its report is.

The status comes from three inputs: H1's matches, the running config (which
sources, parsers and packs are enabled) and H3's counters. It never changes
anything. `--json` gives the same report for scripts and the dashboard;
the Go structs go through tygo.

Health: a stream where over 50% of lines are unparsed for 24 hours raises a
health item, so a log-format change after an upgrade is noticed.

Tests: golden reports for the fixture trees; each status has a case; the
JSON matches the generated types (`make check-types`).

## H3: unparsed-line accounting and samples

- `warden_records_unparsed_total` gains a `stream` label: the source name
  plus the journal identifier or file. Cardinality is capped: the 50 busiest
  streams by name, the rest as `other`.
- For each stream, a ring of up to 20 sampled unparsed lines (newest first,
  at most 512 bytes each), in memory. Sampling never blocks the hot path:
  a full ring drops the sample and counts it.
- Lines can hold personal data and secrets (a password typed as a user name,
  a token in a URL). No redaction exists in warden yet, so H3 adds one
  before a sample is kept: query strings, and values after `password`,
  `pass`, `token`, `key`, `secret` and `Authorization`, become `…`. Raw event
  export (X2b, #86) can reuse it. Samples are kept on disk only with
  `coverage.keep_samples: true` (default off), in a new store table behind
  its own role, with a 7-day TTL and a row cap.
- `warden ctl unparsed [STREAM]` prints counts and samples.

Failure modes: a full ring or a store error drops and counts
(`warden_unparsed_samples_dropped_total`), with a line in
[failure-modes.md](failure-modes.md).

Tests: the replay golden is unchanged apart from the new label; a fake
stream above the cardinality cap lands in `other`; redaction cases.

## H4: generic auth-failure pattern set

A shipped `parser.regex` pattern set (G1) that runs only on records no
other parser turned into an event: the point where
[engine.go:607-608](../internal/core/engine.go) counts a record as unparsed
today. It recognises common failure phrases:

- `pam_unix(...): authentication failure; ... rhost=ADDR`;
- `authentication failed`, `login failed`, `invalid login`,
  `access denied`, `auth failed` near `from ADDR`, `[ADDR]`, `client ADDR`
  or `rip=ADDR`.

It emits `auth.fail` with `service` set from the stream. A line is skipped
if it holds no address or more than one public address, so it cannot pick
the server's own address or an address inside a path.

A rule pack, `generic-auth`, counts these per source and per service. It
ships in **monitor**. Labels belong to rules, not events
([pkg/model/model.go:126-133](../pkg/model/model.go)), and policy matches
the proposing rule's labels, so the pack's rules carry `labels.confidence: 1`
(low). Even when an operator promotes it, that confidence is below the
policy example in [policy.md](policy.md) (`confidence: "<2"` asks), so a
ban needs the operator's approval unless they write a policy that says
otherwise. These events add weight to an incident about the same
source, such as a web probe and an SSH spray.

How it ships is H4's decision. No pack section holds parsers today; the
registered sections are `threshold`, `pathprobe`, `ua_classes` and `yara`
(each calls `section.Register`). Either H4 adds a parser
section, which H6 needs as well, or it ships as a `parser.regex` profile
listed last in `parsers:`. The pipeline already tries parsers in order and
stops at the first that returns events
([internal/core/pipeline.go:69-94](../internal/core/pipeline.go)).

Tests: positive fixtures from Dovecot, vsftpd, Webmin, sudo with `rhost=`;
negative fixtures with two addresses, no address, and lines sshd or Postfix
already parse; the replay golden is unchanged.

## H5: template mining over unparsed lines

A small pure-Go implementation of a Drain-style log template miner (no new
dependency). It masks addresses, numbers, hex strings, paths and quoted
values, then groups lines by their fixed tokens. Input: H3's samples (and the
stored samples when kept). Output, per stream: the top 10 templates with
counts, an example line, and which masked slot holds an address.

It runs on demand (`warden services --templates`) and hourly over the
in-memory samples, with a CPU budget; it never runs on the hot path.
H2 shows the templates under each unparsed service and unclaimed stream.

Tests: golden templates for fixture logs from five services; masking cases;
a budget test that stops early and says so.

## H6: drafted parsers

The agent (A1, on main in `internal/agent`;
[ADR 0010](adr/0010-proactive-agent.md) accepted 2026-11-19) or
`warden draft parser STREAM` turns H5's templates into a `parser.regex`
pattern set draft with fixtures. Untrusted lines reach the model only
through `pkg/llmsafe`, and only when an analyst provider is configured.
The model proposes; nothing is installed without the operator.

A draft is checked before it is queued:

- it compiles (Go's RE2, so no catastrophic backtracking);
- every fixture parses and gives a valid address in the source field;
- on stored samples from *other* streams it matches nothing;
- the hit rate on its own stream's samples is shown.

Drafts go through `internal/drafts`, which G6b (#195) opened to any section
that declares a `section.Draft`. H6 needs the parser section that H4 adds,
with a `Draft`; if H4 ships as a profile instead, a
`v0.6/groundwork-parser-section` PR adds it before H6. An approved draft is
installed as a local pack in **monitor**. Operators can also write the
pattern set by hand and test it with `warden rules test`.

Tests: recorded model output for unit tests (no live model in CI); a draft
that matches another stream is rejected; an approved draft starts in
monitor.

## H7: root inventory and Lynis as a one-shot job

On ADR 0006's job runner (v0.5; [ADR 0006](adr/0006-one-shot-jobs.md)
accepted 2026-11-19), alongside R8 (#21) and E1c (#124):
`warden audit host`, a root job without network, writes facts the daemon
cannot get. The name sits next to `warden audit runtime` and R8's
`warden audit containers` (operator decision, 2026-11-28); `warden scan host`
would collide with `warden scan [PATH...]`, the YARA scan
([cmd/warden/scan.go:27](../cmd/warden/scan.go)). H7 reuses the root
job unit and socket client that R8 builds first, and follows the amendment
to ADR 0006 point 3 for root-equivalent jobs (proposed until the operator
accepts it):

- the process and unit behind each listener (socket inodes in `/proc/*/fd`);
- for each unreadable log, its owner and group, and the group to grant;
- containers and their log drivers through the Docker or Podman socket,
  with read calls only (R7 uses the result to pick per-container parsers);
- `lynis audit system --cronjob --report-file …` when Lynis is installed, so
  `auditor.lynis` no longer depends on the operator's cron. With no network,
  Lynis's version check fails; the job checks that the run still completes.

H2 reads these facts and shows where each came from. The job is off by
default and scheduled by its own systemd timer.

Tests: `make vm-lab` with nginx, Postfix and Docker: the job names the
owner of ports 80, 25 and a published container port; a Lynis report lands
and `auditor.lynis` reads it.

## H8: warden's own state on the System page

The System page groups what warden knows about itself, from health items
that already exist, under "warden on this host":
- the last runs of `warden-scan`, `warden-scan-queue`, `warden-runtime` and
  `warden-intel` (from the scan, runtime and intel health items);
- the age of the intel lists and the GeoIP files;
- the host id, the platform verdict and the hub link.

It adds one health item, `geoip`: the age of each configured GeoIP database
(`web.geoip_db`, and `enricher.geoip`'s `files` and `dir`), `warn` past 60 days, since DB-IP Lite updates
monthly and GeoLite2 at least weekly. Only `warden-geoip.timer` updates them, and
nothing reports when it stops.

It does not run `warden doctor` inside the daemon, and it calls no systemd
tool. Doctor loads the config from a file, asks the daemon for its health
over the ctl socket, and probes nftables, so it belongs to the CLI
([internal/setup/doctor.go:51,436](../internal/setup/doctor.go)). H2's line in
`doctor` is the other direction.

Failure modes: a GeoIP file that can't be read shows `geoip: warn` with the
error; it gets a line in failure-modes.md.

Tests: the `geoip` item for a fresh, an old and a missing file, with a fake
clock.

Proof: on the dev stack, the System page's "warden on this host" shows the
scan's last run and the GeoIP age. `touch -d '90 days ago'` on the database
turns `geoip` to warn.

Files: `internal/core` (health), `internal/geo`, `web/src/pages/System.tsx`,
`docs/failure-modes.md`, `CHANGELOG.md`.

Needs nothing; it follows the [console plan](console-plan.md). Gates: none.

## Invariants

- Discovery and reports change nothing. Config is written by R6 only, with
  `--write`, in `mode: dryrun`.
- New pattern sets and packs (H4, H6) start in monitor; only an operator
  promotes them.
- The model is advisory and sees untrusted lines only through `pkg/llmsafe`.
- Root-only facts come from a one-shot job, not the daemon or the enforcer.
- Sampling and mining never block a source: drop and count, with a metric,
  a health signal and a line in failure-modes.md.
- No cgo; Lynis, Docker and Podman are used as binaries or sockets in jobs,
  never as Go libraries in the daemon.

## Order and milestones

| Phase | Issue | What | Needs | Milestone |
|---|---|---|---|---|
| **H1** | #148 | service catalogue and unprivileged inventory | — (extends R6's `catalogue/services.yaml`; shares `internal/inventory` with D6, `internal/pkgdb` with E1a) | v0.6 Coverage and posture |
| **H3** | #150 | unparsed counters per stream, samples | G5 for the store role (met, #143) | v0.6 Coverage and posture |
| **H2** | #149 | `warden services` report, dashboard page, doctor line | H1, H3 | v0.6 Coverage and posture |
| **H4** | #151 | generic auth-failure pattern set in monitor | G1; decides parser section or profile | v0.6 Coverage and posture |
| **H5** | #152 | template mining | H3 | v0.6 Coverage and posture |
| **H6** | #153 | drafted parsers | H5, H4's parser section, G6b (#195, closed), A1 (on main, ADR 0010 accepted) | v0.6 Coverage and posture |
| **H7** | #154 | root inventory and Lynis job | ADR 0006 job runner (ADR accepted), R8, ADR 0006 point 3 amendment (proposed) | v0.6 Coverage and posture |
| **H8** | #281 | warden's own state on System, GeoIP age | — | v0.6 Coverage and posture |
| **H9** | #51 | Postfix parser and JSON application logs | H1 | v0.6 Coverage and posture |

The GitHub issues carry these milestones; move them if the operator
schedules differently.

If v0.6 has to shrink, H1 and H3 matter most: they let every later phase be
measured.

## Open questions

- Should H2's report be part of `warden doctor` or its own command?
  This plan uses its own command and one summary line in `doctor`.
- Should the catalogue be part of the pack format (G6) from the start, or a
  separate file that packs extend later?
- fail2ban's bans as a signal: import them, or only detect that fail2ban runs
  and warn about duplicate bans?
