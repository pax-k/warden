# Plan: ProjectDiscovery tools (cdncheck, Nuclei, vulnx)

Status: I11–I13 shipped in v0.3.0 (#74, #76, #77, #79; I13 without Ubuntu data, which is G7a #135, shipped in v0.4.0 (PR #194), and without `intel.vulnx`, which is I13c #78 in v0.6); I14 and I15 planned. Replanned 2026-11-19: see [MVP plan](mvp-plan.md). Phases are marked I11…I15 (issues #64–#68) and continue the
[integrations plan](integrations-plan.md) (I1…I10). They build on its I2, I3 and I7, on
the [rule packs plan](rule-packs-plan.md) (R3, R9) and on
[ADR 0006](adr/0006-one-shot-jobs.md). Licences and data formats were checked
on 2026-11-18; recheck them before you depend on any of them.

## Question

ProjectDiscovery ships about 25 open-source tools, almost all MIT and written in Go.
Most of them are for offence: recon, crawling, finding subdomains.
Which ones help a host daemon that reads logs, keeps state and bans
addresses, and how do they fit warden's constraints? Those constraints are pure Go
with no cgo (ADR 0003), an unprivileged daemon plus a tiny root enforcer
(ADR 0002), an advisory-only LLM (ADR 0004), and protection that ships as data,
is backtested and starts in monitor mode (R3).

## Short answer

| Tool | Verdict | How | Phase |
|---|---|---|---|
| **cdncheck** | **Integrate its data** | `enricher.cdncheck` reads cdncheck's `sources_data.json` (CDN, WAF and cloud CIDRs); a CDN/WAF edge is never banned; the daemon warns when it is behind a CDN | I11 |
| **nuclei-templates** | **Integrate as content** | an offline generator turns CVE templates into a path-probe pack with CVE labels; "probe for CVE-X answered 200" becomes its own critical rule | I12 |
| **vulnx** (formerly cvemap) | **Optional source** | per-CVE details (PoCs, templates) for the analyst, with the operator's key; KEV and EPSS come straight from CISA and FIRST, with no key | I13 |
| **nuclei** (scanner) | **Integrate, out of the daemon** | `warden audit exposure`: a one-shot job scans the host's own services with a safe tag allowlist; results become findings | I14 |
| **naabu + httpx** | **Later, from outside** | warden-hub checks each agent's public ports from outside and compares them with `auditor.listeners` | I15 |
| Go libraries in the daemon (cdncheck, nuclei `lib`, `projectdiscovery/utils`) | **No** | heavy dependency trees; warden takes their *data* or runs their *binaries* in a job | — |
| asnmap, notify, interactsh, mapcidr, tlsx, wappalyzergo | **No** | already covered, or not a defender's tool (see [Out of scope](#out-of-scope)) | — |
| subfinder, katana, dnsx, alterx, shuffledns, chaos, uncover, cloudlist | **No** | they map *other people's* attack surface | — |

The pattern matches the integrations plan. Every input becomes an ordinary
event field, label or finding, so it is backtested and monitored like a rule and
can only act through `policy.Decide` and the enforcer. warden takes ProjectDiscovery's
*data* (CIDR lists, templates) into the daemon. It runs ProjectDiscovery's *binaries*
only in one-shot jobs, never in the daemon.

```
cdncheck sources_data.json ─► warden intel update ─► enricher.cdncheck ─► event.Fields[cdn.*] ─┐
nuclei-templates (pinned) ─► warden packs gen nuclei ─► pathprobe pack (cve labels) ──────────┼─► detectors ─► signals ─► correlator
CISA KEV + FIRST EPSS ─► warden intel update ─► store: cve_intel ─► evidence (KEV, EPSS) ──────┘                        │
vulnx (operator key, optional) ─► analyst / chat tool cve_info                                                           ▼
warden audit exposure (nuclei job) ─► findings over ctl socket ─────────────────────────────────────────►  policy.Decide ─► enforcer
```

## What each tool does well (and what it does not)

### cdncheck
- A Go library and CLI (MIT). It answers "is this IP a CDN, a WAF or a cloud
  provider, and which one?" Categories: CDN (CloudFront, Fastly, Akamai,
  Leaseweb…), WAF (Cloudflare, Incapsula, Sucuri…), cloud (AWS, Google, Oracle…).
- The ranges ship as **one data file**, `sources_data.json`, in the repository root.
  It is compiled from `provider.yaml` by a `generate-index` program, and some
  ASN-based providers need a ProjectDiscovery Cloud key to regenerate it. warden
  only reads the published file.
- **Lesson:**
  - The data is what matters. Importing the library would pull in the
    `projectdiscovery/utils` dependency tree for a prefix lookup that warden
    already needs for I3.
  - CDN and WAF edges are a different kind of "benign" from MISP warninglists. They
    are not trustworthy sources: they *carry* other people's traffic. Banning one
    blocks real users, and while the real client IP is unknown (R9), banning
    does not stop the attacker either.

### nuclei-templates
- About 12k templates (MIT), with a `cves.json` index and a checksum file
  in the repository root. 1,496 templates are marked KEV.
- An HTTP CVE template gives the exact paths an exploit or scanner asks for
  (`{{BaseURL}}/cgi-bin/.%2e/.%2e/…`), along with the CVE id, severity and tags.
- **Lesson:**
  - This is the largest maintained list of "paths only a scanner for CVE-X asks
    for". warden's built-in path-probe pack has 29 hand-written patterns.
  - The useful part is the request, not the matcher. warden sees the request in the
    access log. It cannot see the response body, but it does see the status code,
    and "a probe for CVE-X got a 200" is a strong signal on its own.
  - Many template paths are also normal application paths (`/wp-admin/admin-ajax.php`,
    `/api/v1/users`). A generated pack must filter these out and start in monitor.

### nuclei (the scanner)
- A pure-Go binary (MIT) that runs templates against targets and writes JSONL.
- **Risks when warden runs it:**
  - `code`, `headless`, `javascript` and `file` templates run local code, start
    a browser or read files.
  - Interactsh (OAST) sends callbacks to an outside server.
  - `intrusive`, `dos`, `fuzz`, `bruteforce` and `default-login` templates change
    state or try credentials.
- **Lesson:** it is useful for checking the host from the attacker's side
  ("is `.git` exposed on this vhost?"), but only as a capped, allowlisted job
  that cannot reach the internet. That matches ADR 0006, except for the job's
  need to reach the host's own addresses.

### vulnx (formerly cvemap)
- A CLI over ProjectDiscovery's hosted CVE API. It maps a CVE to EPSS, KEV, CPE,
  public PoCs, Nuclei templates and HackerOne reports, with query filters
  (`is_kev:true`, `epss_score:>0.8`). It needs a ProjectDiscovery Cloud Platform
  key (`PDCP_API_KEY`, or `vulnx auth`), and every query goes to their API.
- **Lesson:**
  - KEV and EPSS, the two numbers warden needs most, are free downloads from
    CISA and FIRST, with no key and no per-query traffic. Take them from there.
  - vulnx adds the details (PoCs, a public template, bug-bounty activity). That
    is useful for the analyst, so it is optional.
  - **CPE matching is wrong for distro packages.** Debian, Ubuntu and RHEL backport
    fixes without changing the upstream version, so "nginx 1.22.1 → CVE list"
    produces false positives. Pending updates have to be mapped to CVEs with the
    distro's own data.

### naabu, httpx
- naabu is a port scanner. Its fast SYN mode needs libpcap (cgo) and raw sockets,
  so only its connect scan fits ADR 0003. httpx probes HTTP services.
- **Lesson:** both are worth having only from **outside** the host. From inside,
  `auditor.listeners` already sees every socket, but not what the firewall,
  cloud security group or Docker's port publishing let through. That needs
  a second machine, which is the hub in v1.0.

## Phases

### I11: `enricher.cdncheck` (v0.3 Threat intel; merged, #74)

- **Data.**
  - `warden intel update` (I3) gains a `cdncheck` source: it fetches
    `sources_data.json` from a pinned tag or commit of
    `projectdiscovery/cdncheck`. It checks the file (parses, under the size cap,
    every known category non-empty, Cloudflare present) and swaps it in
    atomically. The last good file stays on any error.
  - A snapshot is embedded at build time (`go:embed`, MIT notice in
    `warden modules`), so a fresh install works offline. A downloaded file newer
    than the snapshot wins.
  - The JSON schema is cdncheck's internal format. Pin it, and fail the update
    loudly (keeping the last good file) if it changes.
- **Lookup.** It shares I3's prefix set (`internal/intel`: an immutable sorted
  prefix set built with `netipx`, swapped by its `Runner`). `Enrich` does one lookup and no I/O.
- **Fields.** `cdn.kind=cdn|waf|cloud` and `cdn.provider=cloudflare|aws|…`.
  `geo.hosting` (#27) stays as it is; `cdn.*` is more specific.
- **Evidence (P0b).** The network section gains "Cloudflare WAF edge
  (cdncheck)". The analyst prompt says that, for an edge address, the real
  attacker is behind it.
- **Policy.** A built-in rule runs after the operator's rules: `block_ip` on a
  key with `cdn.kind` of `cdn` or `waf` is **denied**, with the reason "address is a
  CDN/WAF edge; banning it blocks real users; configure trusted_proxies (R9)".
  An operator rule that matches explicitly can still allow it. `cloud` changes
  nothing (a lot of attack traffic comes from cloud hosts) and is evidence only.
- **Health.** The daemon computes "behind a CDN" from stored events: when more
  than 50% of web events in 24h come from `cdn`/`waf` ranges and
  `trusted_proxies` is unset, it raises a high finding, "bans cannot reach
  attackers behind <provider>". The finding shows in the health endpoint (R5) and on
  the dashboard. This is the first part of R9 and costs almost nothing.
- **Later, R9 (v0.9).** `trusted_proxies` accepts `cdn:cloudflare`-style names,
  resolved from the same data, so operators do not maintain CIDR lists by hand.
- **Tests.** Fixture events from known edge addresses; a replay where a
  brute force comes "from" Cloudflare and the ban is denied with that reason;
  an update with a changed schema keeps the last good file.

### I12: Nuclei CVE path pack (v0.3 Threat intel; merged, #76)

- **Generator.** `warden packs gen nuclei --templates DIR --out FILE` is an
  **offline** command, used by maintainers at release time and by operators
  who want fresher content. It is not a runtime engine.
  - Input: a checkout of a pinned nuclei-templates release, verified against
    `templates-checksum.txt`; `cves.json` lists the CVE templates.
  - It keeps `http` templates whose requests are plain paths
    (`{{BaseURL}}/…` or `{{RootURL}}/…`). The path is cut at the first
    other `{{` variable or `?`. It drops raw-request templates whose path cannot be
    taken out without running the template's DSL.
  - **Specificity filter.** It drops paths shorter than 8 characters or with
    fewer than two segments (unless they have a file extension), plus a
    denylist of common application paths: `/`, `/login`, `/admin`, `/api`,
    `/wp-admin/admin-ajax.php`, `/wp-json/`, `/graphql`… It also drops any
    path that matches the benign corpus (I2: `testdata/` plus a crawl of
    common apps).
  - It merges templates that share a path, keeping every CVE id.
  - Output: a normal pack (`id: nuclei-cves`, version = templates release,
    `mode: monitor`), with attribution and licence in the pack metadata and
    template ids as `ref`.
- **Detector changes (`detector.pathprobe`).**
  - `Pattern` gains optional `cve: [CVE-…]` and `ref` fields, carried into the signal's
    labels (with I1 labels) and into evidence.
  - Thousands of patterns need a better matcher than a loop over substrings:
    Aho-Corasick over the normalized path and raw URI, built once per pack
    load. Target: under 5 µs per event at 5k patterns, measured by a
    benchmark in CI.
  - Weight is 2 by default: specific, but a site may really run the
    software. Templates tagged `kev` get 3.
- **New rule `cve-probe-answered`** (threshold, built-in pack): a pathprobe
  signal with a `cve` label **and** a 2xx status → severity critical,
  notify. A 404 is noise; a 200 means the host may run the vulnerable
  software, and the operator should look now. It proposes nothing beyond
  the normal ban for the requester.
- **Lifecycle.** The pack is backtested on load against 7 days of stored events
  (R3) and starts in monitor. Each new templates release is a new pack version,
  which starts in monitor again, so the operator promotes it after seeing
  "would have fired N times".
- **Corpus (I2).** `make corpus` already plans to replay Nuclei traffic against a
  throwaway nginx. The same pinned templates release is used, so the fixtures and
  the generated pack match.

### I13: CVE exploitability data (v0.3 Threat intel; merged, #77, #79)

- **Data, no key.** `warden intel update` fetches the CISA KEV catalogue (JSON)
  and FIRST's daily EPSS scores (CSV). It checks them (parse, size, row
  count not down by more than 20%) and loads them into a `cve_intel` table in
  the store (CVE id, KEV flag and date added, EPSS score and percentile, fetched at).
  That is about 300k rows: SQLite, not memory.
- **Uses:**
  - **Evidence.** For signals with a `cve` label (I12): "probe targets
    CVE-2021-41773 (KEV since 2021-11-03, EPSS 0.97)".
  - **Labels and policy.** `kev: true` and `epss` become labels policy can match
    (`match: {kev: true}` → shorter count, longer TTL, or notify).
  - **`auditor.updates`.** Today it counts pending security updates. With
    CVE data it can say which pending update fixes a KEV CVE. That needs
    package → CVE mapping from the **distro's** data (see vulnx above):
    - dnf: `dnf updateinfo` already lists advisories with CVE references.
    - apt: Debian Security Tracker JSON, or Ubuntu's OSV export of USNs.
      `warden intel update` fetches it, and the auditor compares the installed
      and candidate versions with a pure-Go dpkg version comparison.
    - The finding becomes "openssl update pending, fixes CVE-… (KEV)", with
      severity raised to high.
- **vulnx (optional, off by default).** `intel.vulnx` takes the operator's
  PDCP key and is queried **by CVE id only**, never with host data. Results are
  cached in the store for 7 days, rate-limited and never on the hot path. It
  backs an analyst and chat tool `cve_info` (PoC count, a public Nuclei
  template, HackerOne activity). Without a key, `cve_info` answers from
  `cve_intel` alone.

### I14: `warden audit exposure`, a self-scan with Nuclei (v0.6 Coverage and posture)

- **A one-shot job (ADR 0006)**, off by default, on a weekly timer. It runs an
  optional, checksum-pinned `nuclei` binary, the same treatment as `yr` in I7.
  - **Targets.** HTTP(S) listeners found by `auditor.listeners`, plus
    configured vhosts (`scan.exposure.vhosts`), which are sent to the local
    addresses with a `Host` header. No DNS is needed.
  - **Templates.** The daemon fetches a pinned nuclei-templates release into
    a directory the job reads (ADR 0006 point 2). The job never updates itself
    (`-disable-update-check`).
  - **Allowlist.** Only the tags `exposure`, `misconfig`, `exposed-panels`, `config`
    and `backup`, and protocols `http` and `ssl`. Always excluded: `intrusive`,
    `dos`, `fuzz`, `bruteforce`, `default-login`, and the `code`, `headless`,
    `javascript`, `file` and `network` protocols. Interactsh is off (`-ni`),
    the rate limit is low, and there are CPU and time caps.
- **Network: needs an amendment to ADR 0006 point 2** (not written yet). This job cannot use
  `PrivateNetwork=yes`, because it has to reach the host's real listeners. It gets
  `IPAddressDeny=any` plus `IPAddressAllow=` for loopback and the host's own
  addresses only, set by the unit generator. It still fetches nothing.
- **Results.** Nuclei's JSONL output becomes findings (`check_id:
  nuclei:<template-id>`, severity mapped, matched URL, template attribution).
  They go to the daemon over the ctl socket, and the daemon diffs them like any auditor's
  findings. The job never acts.
- **Its own traffic must not trigger warden.**
  - Before scanning, the job registers a run with the daemon: run id, start, a
    maximum duration, and the user agent `warden-selfscan/<run-id>`.
  - Events from the host's own addresses with that exact user agent, while the run
    is active, are tagged `selfscan=<run-id>`, stored, and skipped by detectors.
  - An unknown or expired run id is treated as ordinary traffic. So an SSRF
    that makes the app request localhost cannot use the user agent to hide.
  - Second guard: today only loopback is always protected (policy and
    enforcer). I14 adds the host's own interface addresses to that set in both
    places, so a scan over a public address can never ban the host itself.
- **What it is not.** It scans what the services *serve*, from the host
  itself. It does not show what the internet can *reach*; that is I15.

### I15: outside-in exposure from the hub (v1.0 Fleet)

- warden-hub runs naabu (connect scan only) and httpx against each agent's
  public addresses, on a schedule and with the operator's consent per agent.
- The hub compares the result with the agent's `auditor.listeners` findings:
  "Redis 6379 is reachable from the internet" (listening on `0.0.0.0` and not
  filtered by the firewall, cloud security group or Docker's published ports).
- Without a hub, the docs give a one-line recipe to run from another machine.

## Order and milestones

| Milestone | Phases | Depends on |
|---|---|---|
| v0.3 Threat intel | I11 #64, I12 #65, I13 #66 | I11: I3's `warden intel update` and `internal/intel` (shipped in v0.2.0, #40); I12: I1 labels; I2 corpus and fixtures; I13's evidence needs I12's `cve` labels |
| v0.6 Coverage and posture | I13c #78 (optional vulnx behind `cve_info`), I14 #67 | I13c: G4 #131 (chat tool registry), I13's `cve_info`; I14: ADR 0006 and its amendment, `auditor.listeners` |
| v0.9 Kernel and prevention | R9 uses I11's data for `trusted_proxies: [cdn:…]` | I11 |
| v1.0 Fleet | I15 #68 | warden-hub |

Start with I11. It is small, needs no key, and stops warden from banning a
CDN edge today, long before R9 lands. (It was planned for v0.2, which shipped
without it; it moved to v0.3.)

## ADRs this needs

- **Amend [ADR 0006](adr/0006-one-shot-jobs.md) point 2** for I14: a job may reach
  the host's own addresses (`IPAddressAllow=` loopback and host addresses,
  `IPAddressDeny=any` otherwise) when it exists to probe local services. It
  still fetches nothing. No other job gets this.
- No new ADR for I11–I13: they are enrichers, packs and store tables on existing
  module kinds, and act only through policy.

## Out of scope

- **Importing ProjectDiscovery Go libraries into the daemon** (cdncheck,
  nuclei's `lib`, `projectdiscovery/utils`, retryablehttp, fastdialer). They have large dependency
  trees for things warden needs in a few hundred lines. Take the data, or run
  the binary in a job.
- **Running nuclei in the daemon, or with intrusive, credential, code,
  headless or OAST templates.**
- **CPE-based CVE matching of installed packages** (vulnx, NVD): distro
  backports make it wrong. Use the distro's own security data.
- **asnmap:** an online API on the hot path. `enricher.geoip` reads an offline
  ASN database.
- **notify:** `notifier.webhook` covers it, and notify can sit behind a webhook.
- **interactsh:** an out-of-band callback server for attack testing. I14 turns it off.
- **mapcidr:** `net/netip` plus nftables `auto-merge` cover merging for I4.
- **tlsx:** certificate expiry and weak TLS fit `auditor.listeners` with
  `crypto/tls` and no new dependency (an I10 check).
- **wappalyzergo:** R6 fingerprints the host from its own config and packages,
  which is more reliable than fingerprinting responses.
- **ProjectDiscovery Cloud Platform asset monitoring:** it sends asset data to a
  SaaS, which is not warden's model.

## Sources

- cdncheck: https://github.com/projectdiscovery/cdncheck
- nuclei-templates (`cves.json`, checksums, KEV count): https://github.com/projectdiscovery/nuclei-templates
- nuclei: https://github.com/projectdiscovery/nuclei
- vulnx / cvemap docs: https://docs.projectdiscovery.io/tools/cvemap/overview , https://docs.projectdiscovery.io/opensource/cvemap/running.md
- CISA Known Exploited Vulnerabilities catalogue: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST EPSS: https://www.first.org/epss/
- Debian Security Tracker: https://security-tracker.debian.org/tracker/ ; OSV data: https://osv.dev/
- naabu: https://github.com/projectdiscovery/naabu ; httpx: https://github.com/projectdiscovery/httpx
