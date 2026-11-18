# Failure modes

What warden does when a part of it fails, the setting that controls it, the
metric that counts it, and where it shows. `warden ctl health` and the
dashboard's health indicator (status strip, System page) report every
component as ok, warn, fail or off.

| Failure | Behaviour | Setting | Metric | Health |
|---|---|---|---|---|
| **Enforcer unreachable** (not running, socket missing, connection broken) | Automatic actions are **queued** (status `queued`) and retried with backoff (2s up to 1 min). They're applied when the enforcer answers, or marked `failed` after the queue timeout. An alert is sent when the outage starts and when queued actions expire. With `drop`, the action fails at once and an alert is sent. Actions waiting for approval stay pending; approving while the enforcer is down returns an error and changes nothing. | `enforcer.on_unreachable: queue` (default) or `drop`; `enforcer.queue_size: 100`; `enforcer.queue_timeout: 15m` | `warden_enforcer_unreachable_total`, `warden_enforcer_queue_depth`, `warden_enforcer_retries_total`, `warden_enforcer_queue_dropped_total`, `warden_enforcer_queue_expired_total` | `enforcer: fail` with the error and the queue length |
| **Enforcer refuses** an action (never-touch, TTL limits) | Not an outage: the action is marked `failed` with the reason, and the same target isn't re-proposed for 10 minutes. | (none) | `warden_actions_total{status="failed"}` | (none) |
| **A rule pack fails to load at startup** | `keep` logs the error and loads the other packs; the pack shows as FAILED in `warden rules list` and on the Rules page. `fail` refuses to start. | `rules.on_error: keep` (default) or `fail` | (none) | `rules: warn` |
| **A rule pack reload fails** (file change, SIGHUP, API) | The running rule set stays as it is; the error is recorded (`warden ctl rules reloads`) and shown on the Rules page. | (always) | (none) | `rules: warn` until a reload succeeds |
| **Legacy `rule_files` invalid at startup** | The daemon does not start. Use rule packs for keep-going behaviour. | (none) | (none) | (none) |
| **Events dropped** (store writer or source queue full) | Log reading never blocks: excess events are dropped and counted. An alert is sent when the drops within the window reach the threshold. | `store.drop_alert: 100`, `store.drop_window: 5m` (0 disables the alert) | `warden_store_events_dropped_total`, `warden_records_dropped_total{source}`, `warden_drop_alerts_total` | `events: warn` |
| **Analyst over its daily budget** | New incidents are detected and handled as usual, but not sent to the model until the next UTC day. | `analyst.daily_budget` | `warden_analyst_budget_exhausted_total` | `analyst: warn` |
| **Analyst calls fail** (API down, refusal, timeout) | The incident stays unassessed; the next qualifying signal tries again. | `analyst.timeout` | `warden_analyst_calls_total{ok="false"}` | `analyst: warn` with the error until a call succeeds |
| **Analyst evidence unchanged** | Not a failure: the incident isn't sent again. | (none) | `warden_analyst_skipped_unchanged_total` | (none) |
| **Notifier fails** (webhook down) | Retried with backoff (`notifier.webhook` retries), then logged; reports are queued in memory and dropped when the queue is full. | per notifier | (logged) | (none) |
| **A feed set is refused by the enforcer** (prefixes overlap its never_touch, caps exceeded) | The `block_set` is marked `failed` with the reason; the feed shows the problem in `warden ctl feeds` and on the Rules page; the previous version (if any) stays in place until it expires. | `enforcer.feeds` caps in the enforcer's config | `warden_actions_total{kind="block_set",status="failed"}` | (none) |
| **A feed stops updating** (download fails, list older than `max_age`) | The set in place is not renewed and expires after three refresh intervals; the enforcer removes it on its own even if the daemon is down. | list `refresh`, `max_age` | (logged) | (none) |
| **Intel data missing or a download looks wrong** (`warden intel update` for lists, cdncheck, KEV, EPSS) | A download that does not parse, exceeds its size cap or suddenly shrinks is discarded and the previous copy stays. With no copy at all: cdncheck uses its bundled snapshot; `enricher.cve` answers nothing (no KEV / EPSS in evidence, `kev: true` never matches); a reputation list adds nothing. A list older than `max_age` (default 7 days) is no longer used. | list `max_bytes`, `max_age`, `refresh` | (logged) | (none) |
| **Integration client misbehaves** (wrong key, revoked key, too many requests) | `401` / `403` for a bad key or a missing scope; `429` past a burst of 30 requests, then 5 a second per key; bodies over 64 KiB are refused. A finding that arrives while the event queue is full or the pipeline is stopped is refused with `503`; the sender should retry. | `integrations.listen` | (logged per use) | (none) |
| **GeoIP databases missing or broken** | Enrichment and the dashboard map stay off until the files exist; a broken update keeps the previous database. | (none) | (logged) | (none) |

Alerts go to the configured notifiers at most once per 15 minutes per kind.
