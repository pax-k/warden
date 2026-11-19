#!/usr/bin/env bash
# make demo-mvp: the v0.5 MVP story (docs/milestones/v0.5-mvp.md, "Milestone
# demo") on two Lima VMs, every step checking its output.
#
#   host 1 ($WARDEN_DEMO_VM1, default warden-mvp1): nginx, php-fpm, auditd,
#          Docker and warden with every v0.5 feature in its default posture
#   host 2 ($WARDEN_DEMO_VM2, default warden-mvp2): warden-hub and warden
#
#   deploy/demo/mvp/run.sh [all|setup|steps|N...]
#
# FAKE=1 runs the (key) steps against local stand-ins: chat.offline for the
# agent and a recorded Jev answer (testdata/jev) served on host 1. Without
# FAKE, ANTHROPIC_API_KEY and TYPESAFE_API_KEY must be set; they go into host
# 1's warden.env over stdin and are never printed.
#
# WARDEN_DEMO_YR=PATH stages a YARA-X yr binary (for host 1's architecture,
# from a release you checked) on host 1, pinned by its sha256: step 2 then
# also needs a curated signature-base rule (engine yr, I7c) to flag the
# webshell. Without it, step 2 uses warden's own pack with yargo (I7a).
# Prints PASS, FAIL or NOTE per step and a table at the end; exits 1 on a FAIL.
#
# Setup resets both hosts' warden state (store, scan and hub state), so a
# rerun on the same VMs never sees an earlier run's incidents. The run ends
# with a leak check: the values of ANTHROPIC_API_KEY and TYPESAFE_API_KEY
# from this environment must not appear in the demo's output
# (build/demo-mvp/output.txt) or in the VMs' journal, nginx, PHP-FPM or audit
# logs. The values are compared on stdin, never printed or put on a command
# line.
set -uo pipefail
cd "$(dirname "$0")/../../.."
VM1="${WARDEN_DEMO_VM1:-warden-mvp1}"
VM2="${WARDEN_DEMO_VM2:-warden-mvp2}"
FAKE="${FAKE:-0}"
YR="${WARDEN_DEMO_YR:-}"
MODE=live; [ "$FAKE" = 1 ] && MODE=fake
STAGE=/opt/warden-mvp
RESULTS=()
failed=0

h1() { limactl shell --workdir / "$VM1" sudo bash -c "$1"; }
h2() { limactl shell --workdir / "$VM2" sudo bash -c "$1"; }
ctl1() { h1 "sudo -u warden warden ctl $*"; }

pass() { echo "  PASS  step $1: $2"; RESULTS+=("$1 PASS $2"); }
fail() { echo "  FAIL  step $1: $2"; RESULTS+=("$1 FAIL $2"); failed=1; }
note() { echo "  NOTE  step $1: $2"; RESULTS+=("$1 NOTE $2"); }
# wait_for SECONDS HOST CMD: until CMD succeeds on host 1 or 2.
wait_for() {
  local n=$1 h=$2 cmd=$3 i
  for ((i = 0; i < n; i += 2)); do
    "h$h" "$cmd" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}

# Attacker addresses (documentation ranges, outside never_touch), fresh per
# run so a rule's quiet window from an earlier run doesn't hide them.
# Kept in build/demo-mvp/addrs, so single steps after a setup use the same ones.
ADDRS=build/demo-mvp/addrs
# The mode is kept too, so a single step after `FAKE=1 run.sh setup` keeps
# its fake-mode notes.
case "${1:-all}" in [0-9]*) single=1 ;; *) single=0 ;; esac
if [ -f "$ADDRS" ] && [ $single = 1 ]; then
  . "$ADDRS"
else
  A="198.51.100.$((RANDOM % 200 + 20))"   # the web attacker
  B="203.0.113.$((RANDOM % 200 + 20))"    # the SSH login after failures
  C="198.51.100.$((RANDOM % 19 + 1))"     # the CVE probe answered 200
  mkdir -p "$(dirname "$ADDRS")" && printf 'A=%s\nB=%s\nC=%s\nMODE=%s\n' "$A" "$B" "$C" "$MODE" >| "$ADDRS"
fi

# reset_state: stop warden on both hosts, clear its store and state (the
# daemon's, the scan job's and, on host 2, the hub's), start it again. The
# cascade's thresholds file is kept so the daemon starts on the earlier
# run's config; host 1's setup then replaces it.
reset_state() {
  local clear='find /var/lib/warden /var/lib/warden-scan /var/lib/warden-hub -mindepth 1 -maxdepth 1 ! -name eval-thresholds.yaml -exec rm -rf {} + 2>/dev/null; true'
  echo "== reset: warden state on $VM1 and $VM2"
  h1 "systemctl stop warden warden-scan.service warden-scan-queue.service warden-runtime.service 2>/dev/null; $clear; systemctl start warden" || return 1
  h2 "systemctl stop warden warden-hub 2>/dev/null; $clear; systemctl start warden" || return 1
}

setup() {
  if [ "$MODE" = live ]; then
    [ -n "${ANTHROPIC_API_KEY:-}" ] && [ -n "${TYPESAFE_API_KEY:-}" ] ||
      { echo "live mode needs ANTHROPIC_API_KEY and TYPESAFE_API_KEY (or FAKE=1)" >&2; exit 2; }
  fi
  echo "== VMs: $VM1 (web host) and $VM2 (hub)"
  WARDEN_VM="$VM1" scripts/vm-lab.sh all || exit 1
  WARDEN_VM="$VM2" scripts/vm-lab.sh all || exit 1
  reset_state || exit 1
  h1 'export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=600 install -y -q --no-install-recommends nginx php-fpm auditd docker.io python3 >/dev/null' || exit 1
  for vm in "$VM1" "$VM2"; do
    COPYFILE_DISABLE=1 tar -czf - deploy/demo/mvp deploy/audit testdata/eval testdata/jev testdata/corpus \
      testdata/auth.log testdata/auth-repeat.log testdata/access.log |
      limactl shell --workdir / "$vm" sudo sh -c "rm -rf $STAGE && mkdir -p $STAGE && tar --no-same-owner --warning=no-unknown-keyword -xzf - -C $STAGE"
  done
  if [ -n "$YR" ]; then
    [ -f "$YR" ] || { echo "WARDEN_DEMO_YR=$YR: no such file" >&2; exit 2; }
    limactl copy "$YR" "$VM1:/tmp/demo-yr" && h1 'install -D -m 0755 -o root -g root /tmp/demo-yr /usr/local/lib/warden/yr && rm -f /tmp/demo-yr' || exit 1
  fi
  local g1="$STAGE/deploy/demo/mvp/guest-host1.sh" g2="$STAGE/deploy/demo/mvp/guest-host2.sh"
  H1=$(h1 hostname) H2=$(h2 hostname)
  h2 "bash $g2 hub && bash $g2 key $H1 /root/key-h1 && bash $g2 key $H2 /root/key-h2 && bash $g2 daemon /root/key-h2" || exit 1
  # Host 1's key and the hub's CA cross over through this machine, unprinted.
  h2 'cat /root/key-h1 && rm -f /root/key-h1' | h1 "umask 077; cat > /root/key-h1" || exit 1
  h2 'cat /etc/warden/hub-ca.pem' | h1 'cat > /etc/warden/hub-ca.pem && chmod 0644 /etc/warden/hub-ca.pem' || exit 1
  if [ "$MODE" = live ]; then
    printf 'ANTHROPIC_API_KEY=%s\nTYPESAFE_API_KEY=%s\n' "$ANTHROPIC_API_KEY" "$TYPESAFE_API_KEY" |
      h1 'f=/etc/warden/warden.env; touch $f; sed -i "/^ANTHROPIC_API_KEY=/d;/^TYPESAFE_API_KEY=/d" $f; cat >> $f; chown root:warden $f; chmod 0640 $f'
  fi
  h1 "bash $g1 $STAGE $MODE /root/key-h1" || exit 1
}

# api1|api2 PATH: the daemon's ctl API (JSON), read as the warden user.
api1() { h1 "sudo -u warden curl -s --unix-socket /run/wardend/ctl.sock 'http://ctl$1'"; }
api2() { h2 "sudo -u warden curl -s --unix-socket /run/wardend/ctl.sock 'http://ctl$1'"; }
# web ADDR CURL-ARGS...: a request to host 1's site from ADDR (X-Forwarded-For from loopback).
web() { local addr=$1; shift; h1 "curl -s -o /dev/null -w '%{http_code} ' -H 'X-Forwarded-For: $addr' $*"; }
# rules_of KEY: the rule ids of the newest incident with that key, comma-separated.
rules_of() { api1 /v1/incidents | jq -r --arg k "$1" '[.[] | select(.key == $k)][0] | [.signals[].rule_id] | unique | join(",")'; }
incident_id() { api1 /v1/incidents | jq -r --arg k "$1" '[.[] | select(.key == $k)][0].id // empty'; }
# until_ok SECONDS CMD: retry a local check (it may call api1) every 2s.
until_ok() { local n=$1 i; shift; for ((i = 0; i < n; i += 2)); do eval "$*" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }

step1() {
  echo "== 1. A scanner probes the site ($A)"
  web "$A" -A "'sqlmap/1.7.11#stable (https://sqlmap.org)'" http://127.0.0.1/
  for p in /.env /.git/config /wp-config.php.bak /phpinfo.php /backup.sql; do web "$A" "http://127.0.0.1$p"; done
  echo
  if until_ok 30 '[[ "$(rules_of "src_ip:$A")" == *http-scanner-ua* && "$(rules_of "src_ip:$A")" == *path-probe* ]]'; then
    pass 1 "src_ip:$A: $(rules_of "src_ip:$A")"
  else
    fail 1 "src_ip:$A has no UA and path-probe signals: '$(rules_of "src_ip:$A")'"
  fi
}

step2() {
  echo "== 2. An upload exploit drops a webshell; YARA flags it, I8 ties it to $A"
  h1 "printf '%s\n' '<?php echo shell_exec(\$_GET[\"cmd\"]); ?>' > /tmp/demo-shell.php"
  h1 "curl -s -H 'X-Forwarded-For: $A' -F f=@/tmp/demo-shell.php http://127.0.0.1/upload.php" >/dev/null
  h1 'systemctl start warden-scan.service && journalctl -u warden-scan -n 3 -o cat --no-pager | grep -m1 files:' | sed 's/^/  scan: /'
  local f=0 up=0 req=0
  # The file.yara event and the upload join come in once the daemon has the scan's hits;
  # the request for the flagged file comes after that.
  until_ok 30 "api1 '/v1/events?kind=file.yara' | jq -e '.events[] | select(.fields.file == \"/var/www/html/uploads/demo-shell.php\" and (.fields.rule | test(\"php-exec-request-input\")))'" && f=1
  local yr=0 curated=""
  if h1 'test -x /usr/local/lib/warden/yr' 2>/dev/null; then
    yr=1
    until_ok 30 "api1 '/v1/events?kind=file.yara' | jq -e '.events[] | select(.fields.file == \"/var/www/html/uploads/demo-shell.php\" and (.fields.rule | startswith(\"sigbase-webshells-\")))'" &&
      curated=$(api1 '/v1/events?kind=file.yara' | jq -r '[.events[] | select(.fields.file == "/var/www/html/uploads/demo-shell.php" and (.fields.rule | startswith("sigbase-webshells-")))][0] | "\(.fields.rule) by \(.fields.author)"')
  fi
  until_ok 30 '[[ "$(rules_of "src_ip:$A")" == *upload-then-flagged* ]]' && up=1
  web "$A" "'http://127.0.0.1/uploads/demo-shell.php'" >/dev/null
  until_ok 30 '[[ "$(rules_of "src_ip:$A")" == *file-request-flagged* ]]' && req=1
  if [ $f = 1 ] && [ $up = 1 ] && [ $req = 1 ] && [ $yr = 1 ] && [ -n "$curated" ]; then
    pass 2 "file.yara php_exec_request_input (yargo) and $curated (yr, curated) on demo-shell.php; src_ip:$A gained upload-then-flagged and file-request-flagged"
  elif [ $yr = 1 ]; then
    fail 2 "yr is staged but no curated signature-base hit on demo-shell.php (file.yara: $f, upload: $up, request: $req)"
  elif [ $f = 1 ] && [ $up = 1 ] && [ $req = 1 ]; then
    pass 2 "file.yara php_exec_request_input on demo-shell.php; src_ip:$A gained upload-then-flagged and file-request-flagged (yargo, warden's own pack; set WARDEN_DEMO_YR for the yr engine)"
  else
    fail 2 "file.yara event: $f, upload-then-flagged: $up, file-request-flagged: $req; src_ip:$A rules: $(rules_of "src_ip:$A")"
  fi
}

step3() {
  echo "== 3. The webshell runs a shell as www-data (E5); php-fpm crashes (E2)"
  h1 "curl -s -H 'X-Forwarded-For: $A' 'http://127.0.0.1/uploads/demo-shell.php?cmd=id'" | sed 's/^/  shell: /'
  # Five workers killed by SIGSEGV within 10 minutes: service-crash-loop.
  h1 'for i in 1 2 3 4 5; do kill -SEGV "$(pgrep -f "^php-fpm: pool www" | head -n 1)"; sleep 2; done'
  # Each signal opens its own incident (user|exe, comm) or joins the
  # attacker's through a shared entity (step 4).
  local ok=1
  until_ok 30 '[[ "$(rules_of "user:www-data|exe:/usr/bin/dash")$(rules_of "src_ip:$A")" == *exec-service-shell* ]]' || ok=0
  until_ok 30 '[[ "$(rules_of "comm:php-fpm")$(rules_of "src_ip:$A")" == *service-crash-loop* ]]' || ok=0
  if [ $ok = 1 ]; then
    pass 3 "exec-service-shell and service-crash-loop fired"
  else
    fail 3 "exec: '$(rules_of "user:www-data|exe:/usr/bin/dash")', fault: '$(rules_of "comm:php-fpm")', src_ip:$A: '$(rules_of "src_ip:$A")'"
  fi
}

step4() {
  echo "== 4. All of it is one incident, with evidence"
  local id n ev
  id=$(incident_id "src_ip:$A")
  n=$(rules_of "src_ip:$A" | tr ',' '\n' | grep -c .)
  ev=$(api1 "/v1/incidents/$id/evidence" | jq -r '.hash // empty')
  echo "  src_ip:$A ($id): $n rules, evidence $ev"
  if [ -z "$id" ] || [ -z "$ev" ] || [ "$n" -lt 4 ]; then
    fail 4 "the web incident src_ip:$A has $n rules and evidence '${ev:-none}'"
    return
  fi
  echo "  the web steps (probe, upload, flagged file, its requests) are one incident with evidence"
  # The shell joins through the webshell's folder, the crash through the
  # php-fpm worker that ran the shell (Incident.links).
  local links r
  links=$(api1 "/v1/incidents/$id" | jq -r '[.links[]? | "\(.rule) via \(.via)"] | join(", ")')
  r=$(rules_of "src_ip:$A")
  if [[ "$r" == *exec-service-shell* && "$r" == *service-crash-loop* ]]; then
    pass 4 "one incident holds the web, exec and fault signals; links: $links"
  else
    fail 4 "src_ip:$A has $r; links: '${links:-none}'; user:www-data|exe:/usr/bin/dash: '$(rules_of "user:www-data|exe:/usr/bin/dash")', comm:php-fpm: '$(rules_of "comm:php-fpm")'"
  fi
}

step5() {
  echo "== 5. Jev's answers on the incident; the cascade decides whether the LLM runs (J3)"
  local id sc casc
  id=$(incident_id "src_ip:$A")
  sc=$(api1 "/v1/incidents/$id" | jq -r '.scores | select(. != null) | "\(.model): \(.verdict) \(.confidence), \(.answers | length) answers"')
  casc=$(h1 'curl -s 127.0.0.1:9477/metrics' | grep '^warden_cascade_total' | tr '\n' ' ')
  echo "  scores: ${sc:-none}"; echo "  ${casc:-no cascade metric}"
  if [ -n "$sc" ] && [ -n "$casc" ]; then
    pass 5 "Jev scores on the incident ($sc); cascade: $casc$([ "$MODE" = fake ] && echo '(recorded Jev answer, no live model)')"
  else
    fail 5 "scores: '${sc:-none}', cascade: '${casc:-none}'"
  fi
}

step6() {
  echo "== 6. The agent's case file lands in the inbox with its tool trace"
  local id item trace
  id=$(incident_id "src_ip:$A")
  item=$(ctl1 "agent inbox --state all" | jq -r --arg r "$id" '[.[] | select(.job == "investigate" and .ref == $r)][0].id // empty')
  [ -n "$item" ] && trace=$(ctl1 "agent show $item" | jq -r '[.run.trace[]?.tool] | join(",")')
  if [ -n "$item" ] && [ -n "$trace" ]; then
    pass 6 "case $item for $id, trace: $trace$([ "$MODE" = fake ] && echo ' (chat.offline: no live model)')"
  else
    fail 6 "no investigate case with a trace for $id"
  fi
}

step7() {
  echo "== 7. The operator approves the ban; host 2 gets it through the hub as ask"
  local act
  act=$(api1 '/v1/actions?status=pending' | jq -r --arg t "$A" '[.[] | select(.kind == "block_ip" and .target == $t)][0].id // empty')
  [ -n "$act" ] && ctl1 "approve $act" >/dev/null
  local banned=0
  until_ok 20 "h1 'nft list set inet warden blocked4' | grep -qw '$A'" && banned=1
  if [ "$banned" = 1 ] && until_ok 90 "api2 '/v1/actions?status=pending' | jq -e --arg t '$A' '.[] | select(.target == \$t and (.by | startswith(\"hub:\")))'"; then
    pass 7 "approved $act on host 1 (in nftables); host 2 has $(api2 '/v1/actions?status=pending' | jq -r --arg t "$A" '[.[] | select(.target == $t)][0] | "\(.by) \(.status): \(.reason)"')"
  else
    fail 7 "action '$act', banned on host 1: $banned; host 2 pending: $(api2 '/v1/actions?status=pending' | jq -c '[.[] | {target, by}]')"
  fi
}

step8() {
  echo "== 8. An SSH login after failures: urgent item, watch, sshd audit (Compromise follow-up)"
  h1 "for i in 1 2 3 4 5 6; do logger -p authpriv.info -t sshd --id=\$((7000 + i)) 'Failed password for deploy from $B port 4100'\$i' ssh2'; done; logger -p authpriv.info -t sshd --id=7100 'Accepted password for deploy from $B port 41999 ssh2'"
  local item watch out
  until_ok 40 "ctl1 'agent inbox' | jq -e '.[] | select(.job == \"compromise\" and .priority == \"urgent\" and (.title | contains(\"$B\")))'"
  item=$(ctl1 'agent inbox' | jq -r --arg b "$B" '[.[] | select(.job == "compromise" and (.title | contains($b)))][0].id // empty')
  watch=$(api1 /v1/watches | jq -r '[.[]? | select(.by == "agent:compromise")] | length')
  out=$(h1 "journalctl -u warden --since -3min -o cat | grep -c 'urgent: Possible compromise: deploy from $B'")
  local audit
  audit=0
  [ -n "$item" ] && audit=$(ctl1 "agent show $item" | grep -c 'auditor.sshd\|sshd audit')
  if [ -n "$item" ] && [ "${watch:-0}" -gt 0 ] && [ "${out:-0}" -gt 0 ] && [ "${audit:-0}" -gt 0 ]; then
    pass 8 "urgent item $item, $watch agent watch(es), sshd audit in the item, on notifier.stdout$([ "$MODE" = fake ] && echo ' (summary by chat.offline)')"
  else
    fail 8 "item '$item', watches ${watch:-0}, stdout lines ${out:-0}, sshd audit mentions ${audit:-0}"
  fi
}

step9() {
  echo "== 9. A KEV CVE's retro-hunt finds a probe answered 2xx (A4)"
  web "$C" "'http://127.0.0.1/+CSCOT+/translation-table?type=mst&textdomain=/%2bCSCOE%2b/portal_inc.lua&default-language&lang=../'"
  echo
  until_ok 30 "api1 /v1/incidents | jq -e '.[] | select(.key == \"src_ip:$C\" and ((.labels.cve // []) | index(\"CVE-2020-3452\")))'"
  # The 10-minute KEV check needs KEV data from `warden intel update`; the
  # demo doesn't fetch it and starts the job by hand.
  ctl1 'agent run retrohunt CVE-2020-3452' >/dev/null
  local it
  it=$(ctl1 'agent inbox' | jq -r '[.[] | select(.job == "retrohunt" and .priority == "urgent" and (.title | test("CVE-2020-3452.*1 answers 2xx")))][0].title // empty')
  if [ -n "$it" ]; then
    pass 9 "urgent: $it (started by hand; KEV not fetched, so the item says 'not in KEV')"
  else
    fail 9 "no urgent retro-hunt item: $(ctl1 'agent inbox' | jq -c '[.[] | select(.job == "retrohunt") | .title]')"
  fi
}

step10() {
  echo "== 10. The operator rejects a proposal; the agent reviews the rule (A3a)"
  local act it
  act=$(api1 '/v1/actions?status=pending' | jq -r --arg t "$B" '[.[] | select(.kind == "block_ip" and .target == $t and (.by | startswith("rule:")))][0].id // empty')
  [ -n "$act" ] || { fail 10 "no pending rule proposal for $B to reject"; return; }
  ctl1 "reject $act" >/dev/null
  until_ok 40 "ctl1 'agent inbox --state all' | jq -e '.[] | select(.job == \"review\" and .ref == \"$act\")'"
  it=$(ctl1 'agent inbox --state all' | jq -r --arg r "$act" '[.[] | select(.job == "review" and .ref == $r)][0] | "\(.kind): \(.title)"')
  if [ -z "$it" ] || [ "$it" = "null: null" ]; then
    fail 10 "rejected '$act'; no review item"
  elif [[ "$it" == *"no narrower rule"* ]]; then
    if [ "$MODE" = fake ]; then
      note 10 "rejected $act; review ran: $it. The narrower draft needs a model (chat.offline drafts nothing)"
    else
      note 10 "rejected $act; review ran: $it. The model proposed no narrower rule this time"
    fi
  else
    pass 10 "rejected $act; $it"
  fi
}

step11() {
  echo "== 11. A distributed spray under every per-IP threshold: a host-wide baseline signal in dry-run (P1)"
  local line
  line=$(h1 "set -a; . /etc/warden/warden.env; set +a; cd $STAGE && warden eval -c /etc/warden/warden.yaml --corpus testdata/eval/corpus.yaml --root . --thresholds ''" | grep '^forecaster')
  echo "  $line"
  if [[ "$line" == *"spray caught: true"* && "$line" == *"busy hour: false"* ]]; then
    pass 11 "replayed spray (60 addresses x 2 tries) caught by detector.baseline, busy hour quiet (warden eval's replay, dry-run)"
  else
    fail 11 "${line:-no forecaster line}"
  fi
}

step12() {
  echo "== 12. The nightly audit shows a stale runtime (E1a) and a harden plan diff"
  # An nginx update with its restart held back, then the runtime job.
  h1 'printf "#!/bin/sh\nexit 101\n" > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q --reinstall nginx-common nginx >/dev/null 2>&1; rc=$?
      rm -f /usr/sbin/policy-rc.d; exit $rc' || echo "  apt reinstall failed"
  h1 'systemctl start warden-runtime.service'
  local stale audit plan
  stale=$(ctl1 runtimes | jq -r '[.runtimes[] | select(.stale) | .unit] | join(",")')
  audit=$(ctl1 audit | grep -c '"check_id": "runtime-stale:nginx.service"')
  plan=$(h1 'warden harden plan' | grep -c '^+++ ')
  echo "  stale: $stale; audit runtime-stale:nginx lines: $audit; harden plan files: $plan"
  if [[ ",$stale," == *",nginx.service,"* ]] && [ "$audit" -gt 0 ] && [ "$plan" -gt 0 ]; then
    pass 12 "runtime-stale:nginx.service in the audit, harden plan diffs $plan file(s), nothing applied"
  else
    fail 12 "stale '$stale', audit $audit, plan $plan"
  fi
}

# briefed: a briefing in the inbox, and its text with warden's counts on
# notifier.stdout in this daemon's journal (its current invocation, so an
# earlier run's briefing does not count).
briefed() {
  h1 'id=$(systemctl show -p InvocationID --value warden); [ -n "$id" ] && journalctl "_SYSTEMD_INVOCATION_ID=$id" -o cat --no-pager | grep -q "Counted by warden"' &&
    ctl1 'agent inbox --state all' | jq -e 'any(.[]; .job == "briefing")' >/dev/null 2>&1
}

step13() {
  echo "== 13. The morning briefing (reporting.digest_every: 2m in the demo)"
  if until_ok 180 briefed; then
    if [ "$MODE" = fake ]; then
      note 13 "briefing in the inbox and on notifier.stdout with warden's counts; ranking needs a model (chat.offline)"
    else
      pass 13 "briefing in the inbox and on notifier.stdout"
    fi
  else
    fail 13 "no briefing with warden's counts from this daemon (inbox briefings: $(ctl1 'agent inbox --state all' | jq '[.[]? | select(.job == "briefing")] | length' 2>/dev/null))"
  fi
}

step14() {
  echo "== 14. warden eval: Jev's accuracy, false-positive rate and calibration"
  local out
  out=$(h1 "set -a; . /etc/warden/warden.env; set +a; cd $STAGE && warden eval -c /etc/warden/warden.yaml --jev --no-forecaster --corpus testdata/eval/corpus.yaml --root . --thresholds ''")
  echo "$out" | sed 's/^/  /'
  if echo "$out" | grep -q '^scorer:scorer.jev'; then
    if [ "$MODE" = fake ]; then
      note 14 "eval ran over 15 labels against the recorded Jev answer: the numbers are not Jev's"
    else
      pass 14 "$(echo "$out" | grep '^scorer:scorer.jev')"
    fi
  else
    fail 14 "no scorer row"
  fi
}

steps() {
  local n
  for n in "$@"; do "step$n"; done
  echo
  echo "===== demo-mvp ($MODE)"
  printf '  %s\n' "${RESULTS[@]}"
  return $failed
}

# keys: the key values in this environment, one per line, for grep -f.
# Never printed: they only go to grep's stdin. The stand-in Jev key that
# host 1's fake setup writes to warden.env (read from guest-host1.sh, so
# there is one copy) is checked too, so the check reads the VMs' logs in
# every run. The whole journal is read on purpose: a key logged by any
# earlier run is still a leak.
keys() {
  local v
  for v in "${ANTHROPIC_API_KEY:-}" "${TYPESAFE_API_KEY:-}" \
    "$(sed -n "s/.*echo 'TYPESAFE_API_KEY=\([^']*\)'.*/\1/p" deploy/demo/mvp/guest-host1.sh)"; do
    [ ${#v} -ge 8 ] && printf '%s\n' "$v"
  done
  return 0
}
# The logs the leak check reads on each host (missing ones are skipped).
LEAK_LOGS='/var/log/nginx /var/log/php*-fpm.log /var/log/audit'

# leak_check OUTPUT: fails when a key value is in the demo's output or a
# host's journal, nginx, PHP-FPM or audit logs. Prints only where.
leak_check() {
  local out=$1 hits=() vm h
  if [ -z "$(keys)" ]; then
    echo "  PASS  leak check: no key values in this environment, nothing to look for"
    return 0
  fi
  keys | grep -qFf - "$out" && hits+=("demo output")
  for h in 1 2; do
    vm=$VM1; [ $h = 2 ] && vm=$VM2
    # The patterns come in on stdin, kept as fd 3 so the journal can be piped.
    keys | "h$h" 'exec 3<&0; journalctl -o cat --no-pager 2>/dev/null | grep -qaFf /dev/fd/3' && hits+=("$vm journal")
    keys | "h$h" "grep -rqsaFf /dev/stdin $LEAK_LOGS" && hits+=("$vm nginx/php-fpm/audit logs")
  done
  if [ ${#hits[@]} -eq 0 ]; then
    echo "  PASS  leak check: no key value in the demo output, or in either host's journal, nginx, php-fpm or audit logs"
    return 0
  fi
  echo "  FAIL  leak check: a key value appears in: ${hits[*]}"
  return 1
}

ALL="1 2 3 4 5 6 7 8 9 10 11 12 13 14"
main() {
  case "${1:-all}" in
    all) setup && steps $ALL ;;
    setup) setup ;;
    steps) steps $ALL ;;
    [0-9]*) steps "$@" ;;
    *) echo "usage: $0 [all|setup|steps|N...]" >&2; exit 2 ;;
  esac
}

# A whole run starts the output afresh; setup and single steps add to it,
# so the leak check after a step also covers the setup that sent the keys.
OUT=build/demo-mvp/output.txt
mkdir -p "$(dirname "$OUT")"
[ "${1:-all}" = all ] && : >| "$OUT"
main "$@" 2>&1 | tee -a "$OUT"
rc=${PIPESTATUS[0]}
case "${1:-all}" in
  all | setup | steps | [0-9]*) leak_check "$OUT" || rc=1 ;;
esac
exit "$rc"
