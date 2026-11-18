# Plan: what warden can take from SpiderFoot

Status: S1 shipped in v0.3.0 (ec55260, #114); S2–S7 proposed, not scheduled, no issues yet (still unscheduled after the 2026-11-19 replan, see [MVP plan](mvp-plan.md)). Phases are marked S1…S7.
They build on the [integrations plan](integrations-plan.md) (I3, I4, I6, I7, I10),
the [ProjectDiscovery plan](projectdiscovery-plan.md) (I11, I14, I15) and
[ADR 0006](adr/0006-one-shot-jobs.md). Sources were read from
`smicallef/spiderfoot` at `0f815a2` and every URL named below was fetched on
2026-11-18. Licences and terms are **not** confirmed unless stated; recheck
them before shipping a URL in `intel.Builtin`.

## Question

SpiderFoot is an OSINT recon tool: give it a target (a domain, IP, e-mail,
name) and 233 modules chain lookups to map everything known about it. It is
built for offence and investigation. Which of its modules, data sources and
ideas help a host daemon that reads logs, keeps state and bans addresses, under
warden's constraints (pure Go, no cgo, unprivileged daemon plus tiny root
enforcer, advisory-only LLM, protection that ships as data and starts in
monitor)?

## Short answer

SpiderFoot itself is **not** something to integrate. It is Python, its last
commit is 2023-11-05, it points its modules at *someone else's* attack surface,
and several of its sources are dead (see [Dead or stale](#dead-or-stale-sources)).
What is worth taking is a short list of **data sources** and **two ideas**:

1. Use the same reputation lists **on your own server**. If your host's IP or
   website shows up on blocklist.de, a DNSBL or Quad9's malware filter, it is
   probably compromised and attacking others. Logs do not show that, and it is
   how most VPS owners find out today: from an abuse e-mail.
2. Label every source with **what it sends out** (nothing, an attacker's IP,
   or your own IP or domain), on top of the access model and terms SpiderFoot
   already records.

| Tier | What | SpiderFoot modules | Phase | Milestone |
|---|---|---|---|---|
| **1** | Four more bulk lists in `enricher.iplist` (CINS Army, Emerging Threats compromised, GreenSnow) and a Tor exit label | `sfp_cinsscore`, `sfp_emergingthreats`, `sfp_greensnow`, `sfp_torexits` | S1 | v0.3 (shipped, #114) |
| **1** | `intel.count`: how many independent lists name an address; corroboration in rules and policy | correlation `multiple_malicious` | S1 | same |
| **1** | `auditor.reputation`: is **this host** listed? Own IPs against downloaded lists, DNSBLs; own vhosts against filtering resolvers | `sfp_spamhaus`, `sfp_spamcop`, `sfp_uceprotect`, `sfp_dronebl`, `sfp_quad9`, `sfp_cloudflaredns`, `sfp_adguard_dns`, `sfp_opendns` | S2 | not scheduled (groundwork: G2 #129, v0.6) |
| **2** | `intel.lookup`: on-demand, cached per-IP lookups behind the analyst / chat `ip_info` tool (a known v0.1 gap) | `sfp_greynoise_community`, `sfp_isc`, `sfp_abuseipdb` (check), `sfp_shodan` (→ InternetDB) | S3 | not scheduled (groundwork: G3 #130, v0.6) |
| **2** | What the internet sees on **your** IP, without a hub: InternetDB / LeakIX vs `auditor.listeners` | `sfp_shodan`, `sfp_leakix`, `sfp_censys` | S4 | not scheduled |
| **2** | Source metadata: access model, terms, and what each source **sends** | the `dataSource` block every module carries | S5 | with S2/S3 |
| **3** | DNSBLs and Project Honey Pot http:BL for inbound mail / web attackers | `sfp_spamhaus`, `sfp_spamcop`, `sfp_dronebl`, `sfp_abusix`, `sfp_honeypot` | S6 | after postfix parser (#51) |
| **3** | Outbound IOC domains (miner pools, malware C2) once outbound connections are visible | `sfp_coinblocker`, `sfp_abusech`, `sfp_threatfox`, `sfp_botvrij`, `sfp_stevenblack_hosts` | S7 | not scheduled (after `source.ebpf`, v0.9, or I9, v0.6) |
| **3** | Smaller ideas: retire.js data in the I7 scan job, base64 decoding before pathprobe, RDAP abuse contacts, CT monitoring of own names, TLS checks | `sfp_tool_retirejs`, `sfp_base64`, `sfp_ripe`/`sfp_arin`, `sfp_crt`/`sfp_certspotter`, `sfp_sslcert`/`sfp_tool_testsslsh` | — | see [Tier 3](#tier-3-later-each-waits-on-something) |
| **No** | ~150 modules: people / social / phone / e-mail OSINT, subdomain and passive-DNS recon, search engines, cloud bucket finders, crypto, active scanners, content extractors, breach search | see [Out of scope](#out-of-scope) | — | — |

## What SpiderFoot is

- 233 modules (`modules/sfp_*.py`), MIT. Each declares `watchedEvents` and
  `producedEvents`; the scanner chains them (an `IP_ADDRESS` event triggers
  every module that watches IPs, which emit `MALICIOUS_IPADDR`, `NETBLOCK_OWNER`…).
- By category: Reputation Systems 67, Search Engines 47, Content Analysis 27,
  Crawling and Scanning 20, Passive DNS 15, Leaks / Breaches 12, Social Media 11,
  Real World 10, DNS 10, Public Registries 7, Secondary Networks 5.
- By access model (its own `dataSource.model` field): free without a key 88,
  free with a key but rate-limited 61, local only 56, free with a key 11,
  commercial 8, free but limited 7, private 2.
- 39 YAML correlation rules (`correlations/`) over scan results: thresholds,
  outliers, "seen only via brute force", "malicious per ≥ 2 sources".
- **Lesson:** the reputation category is the only large overlap with warden,
  and there warden's design is already stronger (bulk download, offline
  lookup, monitor before block). SpiderFoot queries most sources per
  indicator, live. warden should prefer the sources that publish a bulk file
  and keep per-IP APIs for on-demand evidence.

## Tier 1: small, no key, fits existing modules

### S1: more lists, a Tor label and `intel.count`

- **New `intel.Builtin` lists** (off by default, monitor, like I3). All three
  are plain text and parse with the existing `plain` format:

  | Name | URL | Size (2026-11-18) | Proposed confidence | Note |
  |---|---|---|---|---|
  | `cins-army` | `https://cinsscore.com/list/ci-badguys.txt` | 214 KB, ~15k IPs | 2 | Sentinel IPS honeypot network; terms to confirm |
  | `et-compromised` | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | 8 KB | 2 | Proofpoint ET Open; terms to confirm |
  | `greensnow` | `https://blocklist.greensnow.co/greensnow.txt` | 26 KB | 2 | brute force and scanning on SSH, FTP, mail; terms to confirm |

- **Tor exits are a label, not a reputation hit.**
  - Source: `https://check.torproject.org/torbulkexitlist` (18 KB, refreshed hourly upstream).
  - It sets `net.anon=tor`, the same kind of field as `cdn.kind`, not
    `intel.lists`. Running a Tor exit is not malicious, and banning one blocks
    everyone behind it.
  - Rules can still use it (for example, alert on a successful SSH login
    through Tor). Ordinary rules still ban an attacking exit; policy
    escalation raises any TTL to its ladder, so "short bans for Tor" would need
    a policy change and is not part of S1. Evidence shows it, and the analyst
    prompt says the real source is unknown.
  - Never a feed-blocked set (I4) by default.
- **`intel.count`** (from SpiderFoot's `multiple_malicious` correlation): the
  number of *independent* lists that name the address. Lists from the same
  provider count once (`feodo` and `threatfox` are both abuse.ch), so each list
  gains a `provider` field. Rules and policy can then say "two independent
  lists agree": `match: {intel.count: ">=2"}` → longer TTL, or `auto` where one
  list alone would `ask`.
- **Tests:** fixtures per format; a backtest showing how many stored events each
  new list would have tagged; `intel.count` with two lists from one provider is 1.

### S2: `auditor.reputation` (is this host listed?)

The most useful idea in this plan. A listed host is usually a compromised host
(a cracked SSH account running a scanner, a WordPress plugin sending spam, a
miner). warden's logs cannot show outbound abuse; the outside world's lists can.

- **Inputs**: the host's own public addresses (interface addresses, which I14
  also collects, plus `audit.reputation.addresses` for NAT and floating IPs) and
  the vhost names warden already knows (`scan.exposure.vhosts`, nginx
  `server_name`s once R6 reads them).
- **Checks**, nightly, findings diffed like every auditor:
  1. **Downloaded lists** (no extra traffic): own addresses against every list
     `warden intel update` already keeps. A hit on blocklist.de, CINS or
     GreenSnow means someone reported *this* host for attacks. Severity high.
  2. **DNSBLs** (one DNS query per address per list; sends your own IP):
     Spamhaus ZEN (XBL / CSS mean exploited or spamming), SpamCop,
     UCEPROTECT level 1, DroneBL. Off by default. Spamhaus refuses queries that
     arrive through large public resolvers and answers `127.255.255.254`; the
     check must recognise that answer and report "query blocked", not "clean".
  3. **Filtering resolvers** for vhost names (sends your own names): resolve
     through Quad9 (`9.9.9.9`), Cloudflare for Families (`1.1.1.2`) and AdGuard
     next to an unfiltered resolver. Blocked by a filter but resolving normally
     elsewhere means your site is flagged for malware or phishing, often the
     first sign of injected content. Off by default.
- **Never acts.** Findings only, with the list name, the date first seen and the
  delisting page. Being listed is not something warden can fix.
- **Lesson from SpiderFoot:** it runs these checks against a *target*. Pointed
  at yourself they become a compromise detector that needs no agent on the
  network and no log at all.

## Tier 2: opt-in, keyed or per-query

### S3: `intel.lookup` and the `ip_info` tool

The roadmap lists "the analyst has no IP lookup tool (`ip_info`)" as a v0.1
limitation. Bulk lists answer "is it listed?"; these answer "what is it?".

- **An interface, not one vendor:** `Lookup(ctx, addr) (Facts, error)`, called
  only when an incident is created or the chat agent asks, never per event. Results
  are cached in the store for 7 days, rate-limited per provider, and each sends
  **only the attacker's address**.
- **Providers to start with** (all checked live on 2026-11-18):
  - **GreyNoise Community** (free key): `noise` (mass internet scanner),
    `riot` (known business service), `classification`, `name`. `riot` behaves
    like a warninglist hit; `noise` means "background scanning, not targeting
    you": lower priority, short TTL, no escalation.
  - **SANS ISC / DShield** `isc.sans.edu/api/ip/` (no key): report count,
    targets, first and last seen. Its `threatlist` endpoints list research
    scanners, which can feed `enricher.warninglist`.
  - **Shodan InternetDB** `internetdb.shodan.io/<ip>` (no key, non-commercial
    terms): open ports, tags (`compromised`, `proxy`, `vpn`, `self-signed`),
    CVEs. Lets the analyst say "this is a compromised MikroTik router".
  - **AbuseIPDB check** (the key warden already uses for the blacklist):
    the score and report categories for addresses below the list's 90 cut.
- Facts land in evidence (P0b) and in `ip_info`. They may set labels policy can
  match (`intel.noise`, `intel.riot`), but they never propose an action.

### S4: what the internet sees on your own IP

A cheap step towards I15 for operators without a hub.

- **Shodan InternetDB** for each own address (no key, non-commercial): ports
  and services Shodan saw open, compared with `auditor.listeners`. "Shodan saw
  6379 (Redis) open on 203.0.113.5 nine days ago" is a strong finding even when
  the port is closed now.
- **LeakIX** (free key): leaks found on your address, such as an exposed
  `.env`, an open Elasticsearch or a `.git` directory.
- **Censys** (free key, small quota) as an alternative.
- Weekly, off by default; it sends your own IP, so S5's `sends: own` is shown
  before the operator turns it on. Findings only. Data is days old, so findings
  say when the scan happened.

### S5: source metadata

SpiderFoot's `dataSource` block (website, model, references, key instructions,
description) is why its UI can show which modules need a key. warden's
`intel.Source` has `Licence()` and lists carry `NoRedistribute`. Add:

- `Access`: `none` | `free_key` | `commercial` (SpiderFoot's model, simplified).
- `Terms`: `commercial_ok` true/false, plus the existing `NoRedistribute`
  (the hub, #62, must not redistribute those).
- `Sends`: `nothing` (bulk download) | `attacker` (per-IP lookups, S3) |
  `own` (S2 DNS checks, S4). New in this plan and the one that matters: S2–S4
  are the first features that send anything about the operator's host out.
- Shown in `warden intel list`, `warden modules` and the dashboard's sources
  page, with the key's environment variable and the sign-up link.

## Tier 3: later, each waits on something

- **S6: DNSBLs and http:BL for inbound attackers.** After the postfix parser
  (#51) gives warden SMTP auth events: Spamhaus ZEN, SpamCop, DroneBL, Abusix
  (free key) on the source of SMTP auth failures; Project Honey Pot http:BL
  (free key, DNS) for web sources (threat score, days since last seen, type:
  harvester, comment spammer, search engine). Per-IP DNS, cached, through
  the S3 interface.
- **S7: outbound IOC domains.** CoinBlocker (mining pools), abuse.ch ThreatFox
  domains, botvrij, Steven Black's malware hosts. Useless until warden sees
  outbound connections or DNS queries: v0.9 `source.ebpf` connect events, or I9's
  osquery `process_open_sockets`. Then "a process on this host talks to a
  mining pool" is a critical finding.
- **retire.js data in the I7 scan job.** retire.js's vulnerability repository
  (JSON) maps JavaScript library versions to CVEs. The scan job can hash or
  version-match `.js` files in webroots: "jquery 1.12.4 in /var/www/shop, 4
  CVEs". Licence of the data to confirm.
- **Decode before matching** (`sfp_base64`'s idea): decode base64 and
  double-URL-encoded query values before `detector.pathprobe` and injection
  rules, behind a flag, and measure the change with the CRS corpus (#47).
- **RDAP abuse contacts** (`sfp_ripe`, `sfp_arin`; BGPView is gone): a chat tool
  `whois` that returns the netblock's abuse e-mail, so the agent can draft an
  abuse report for the operator to send.
- **Certificate Transparency for own names** (`sfp_crt`, `sfp_certspotter`): a
  certificate issued for one of your vhosts that your host did not request.
  Brand protection more than host defence; low priority.
- **TLS checks** (`sfp_sslcert`, `sfp_tool_testsslsh`): expiry, hostname
  mismatch, old protocols. Already planned as an I10 check with `crypto/tls`.
- **More per-IP APIs through S3** only if operators ask: AlienVault OTX,
  VirusTotal, Pulsedive, X-Force, IPQualityScore, MetaDefender, Maltiverse,
  Fraudguard, ThreatJammer, Onyphe, ipregistry, Focsec. Spur (commercial) is the
  one with something the others lack: residential-proxy detection, the case
  where an IP ban helps least.
- **VoIPBL** only if a SIP / Asterisk parser lands. Its file is 2 MB and
  contains entries such as `0.0.0.0/31`, so it needs filtering against bogons.

## Dead or stale sources

Fetched on 2026-11-18. Do not port these:

| Module | Source | State |
|---|---|---|
| `sfp_alienvaultiprep` | `reputation.alienvault.com/reputation.generic` | Last-Modified 2021-11-12 |
| `sfp_abusech` (SSLBL part) | `sslbl.abuse.ch/blacklist/sslipblacklist.txt` | "Last updated 2025-01-02" |
| `sfp_abusech` (URLhaus part) | `urlhaus.abuse.ch/downloads/text_online/` | 410 Gone (keyed API now) |
| `sfp_talosintel` | `snort.org/downloads/ip-block-list` | returns a terms page, not a list |
| `sfp_multiproxy` | `multiproxy.org/txt_all/proxy.txt` | returns HTML |
| `sfp_bgpview` | `api.bgpview.io` | no response |
| `sfp_threatcrowd` | `threatcrowd.org` | no response |
| `sfp_threatminer` | `api.threatminer.org` | no response |
| `sfp_crobat_api` | `sonar.omnisint.io` | parked domain |
| `sfp_sorbs` | `sorbs.net` | no response |
| `sfp_hosting` | `client9/ipcat` `datacenters.csv` | unmaintained; DB-IP `geo.hosting` and cdncheck cover it |

Also seen: the DShield "recommended block list" (`feeds.dshield.org/block.txt`)
is live but is only the top 20 /24s and is CC BY-NC-SA. Use ISC's per-IP API (S3) instead.

## Out of scope

- **Running SpiderFoot, or ingesting its output.** Python runtime, unmaintained
  since 2023-11, offence-shaped. warden takes its source list, not its code.
- **People, social, phone and e-mail OSINT** (about 45 modules: `sfp_accounts`,
  `sfp_hunter`, `sfp_gravatar`, `sfp_twitter`, `sfp_numverify`, `sfp_venmo`,
  `sfp_googlemaps`, …). They target people, and nothing in a host's logs needs them.
- **Recon of other people's attack surface**: passive DNS, subdomain enumeration,
  search engines, reverse whois, similar and typo domains (`sfp_tool_dnstwist`),
  TLD search, company registries, app stores, Tor and paste search, `sfp_spider`,
  `sfp_crossref`. Same reasoning as subfinder and friends in the ProjectDiscovery plan.
- **Cloud bucket finders** (S3, Azure, GCS, DigitalOcean, Grayhat Warfare).
- **Active scanners** (`sfp_tool_nmap`, `sfp_portscan_tcp`, `sfp_tool_nbtscan`,
  `sfp_tool_onesixtyone`, `sfp_tool_nuclei`, `sfp_tool_snallygaster`,
  `sfp_junkfiles`, `sfp_tool_wafw00f`): I14 and I15 already cover scanning the
  host itself, with an allowlist and from the right place.
- **Fingerprinting** (`sfp_tool_wappalyzer`, `sfp_tool_whatweb`,
  `sfp_tool_cmseek`, `sfp_webframework`, `sfp_whatcms`): R6 reads the host's
  own config and packages instead.
- **Content extractors** (credit cards, IBANs, names, phones, hashes, errors in
  page bodies): warden does not see response bodies.
- **Breach and leak search** (HIBP, Dehashed, Leak-Lookup, IntelX, psbdmp,
  Trashpanda): about accounts and e-mails, not hosts. LeakIX for your own IP is
  the exception (S4).
- **Cryptocurrency** modules.

## Related, not from SpiderFoot

Two things came up while checking sources:

- **Spamhaus ASN-DROP** (`www.spamhaus.org/drop/asndrop.json`, live): whole
  ASNs run by criminals. warden already sets `geo.asn`, so it is a lookup by
  ASN, not by prefix. Fits S1.
- **Reporting to AbuseIPDB** (its `report` endpoint, with the key warden already
  has): the contribute side of v0.3's goal, like I6 sightings. Opt-in, only
  for bans the operator confirmed or policy applied from a high-confidence rule,
  and it sends the attacker's address, the categories and a comment without host data.

## Order

| Phase | Depends on | Size |
|---|---|---|
| S1 | I3 (`intel.Builtin`, `plain` format) | small: three list entries, one label source, a count field |
| S5 | — | small; do it with S2 or S3, before anything sends data |
| S2 | S5; own-address set from I14 (or config); G2 (#129) for list formats | medium: a new auditor, DNS client with a chosen resolver |
| S3 | S5; P0b evidence; chat tools; G3 (#130) `intel.Lookup` | medium once G3 exists: the `ip_info` tool and remaining providers |
| S4 | S3's interface; `auditor.listeners` | small once S3 exists |
| S6 | S3; postfix parser (#51) | small |
| S7 | v0.9 `source.ebpf` or I9 (v0.6) | small once outbound events exist |

G3 in the [extensibility map](extensibility-map.md#g3-per-ip-lookup-providers)
(v0.6, #130) builds S3's interface (asynchronous lookups, rate limit, cache)
with its first providers, so S3 itself is the `ip_info` tool on top.

Start with S1 (no key, a few hours, more signal for the existing rules), then
S5 and S2: "your server is on a blocklist" is a finding no other part of
warden can produce and the one that most changes what an operator does next.

## Sources

- SpiderFoot: https://github.com/smicallef/spiderfoot (commit `0f815a2`, 2023-11-05); module metadata parsed from `modules/sfp_*.py`, correlation rules from `correlations/`
- CINS Army: https://cinsscore.com/ · Emerging Threats: https://rules.emergingthreats.net/ · GreenSnow: https://greensnow.co/
- Tor exit list: https://check.torproject.org/torbulkexitlist
- Spamhaus DNSBL usage and public resolvers: https://www.spamhaus.org/faq/section/DNSBL%20Usage
- GreyNoise Community API: https://docs.greynoise.io/ · SANS ISC API: https://isc.sans.edu/api/ · Shodan InternetDB: https://internetdb.shodan.io/ · LeakIX: https://leakix.net/
- Project Honey Pot http:BL: https://www.projecthoneypot.org/httpbl_api.php
- CoinBlocker lists: https://zerodot1.gitlab.io/CoinBlockerListsWeb/
- retire.js: https://github.com/RetireJS/retire.js
