# Writing rules

Detection rules are YAML. They live in `rules/*.yaml` (the `rule_files` of
`detector.threshold`), in rule packs under `threshold:` (see
[rule-packs-plan.md](rule-packs-plan.md)), or come from approved drafts. The
vocabulary follows [Sigma correlation rules](https://sigmahq.io/docs/meta/correlations.html),
so rules translate to and from Sigma with little change.

## Fields

| Field | Meaning |
|---|---|
| `id` | Lowercase, unique across every rule source. |
| `description` | One sentence. |
| `type` | `event_count`, `value_count`, `temporal`, `temporal_ordered` or `match`. Optional: derived from the other fields (see [aliases](#older-form)). |
| `match` | `{field: glob}`; all must match. `*` spans any characters (including `/`), `?` one character, `[...]` a class, `a\|b` either alternative. |
| `when` | Optional [expr-lang](https://expr-lang.org) condition, e.g. `user != "git" && fields["geo.country"] in ["CN", "RU"]`. |
| `rules` | For `temporal` / `temporal_ordered`: ids of `match` rules, the steps. |
| `group_by` | Field, or list of fields, forming the correlation key: `src_ip` or `[src_ip, user]`. |
| `distinct` | `value_count`: the field whose distinct values are counted. |
| `count` | `event_count` / `value_count`: fire at this many. `temporal_ordered`: events needed for the first step (default 1). |
| `timespan` | Window, e.g. `10m` (`window` is the same). |
| `severity` | `info`, `low`, `medium`, `high`, `critical`. |
| `propose` | `{kind: block_ip, target: src_ip, ttl: 1h}`. Omit to alert only. `target` defaults to the first `group_by` field; `ttl: 0` lets policy escalation choose. |
| `labels` | See [labels](#labels). |

Fields available to `match`, `when` and `group_by`: `kind`, `src_ip`, `user`,
`source`, and whatever the parser sets (`service`, `status`, `path`, `method`,
`ua`, `ua_class`, with GeoIP on `geo.country`, `geo.asn`, `geo.org`,
`geo.hosting`). In `when`, a field with a dot or dash in its name is read as
`fields["geo.country"]`; the others are also available by name (`status`).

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
A proposal without labels matches no rule that has a label condition.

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
