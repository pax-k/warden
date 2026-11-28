#!/usr/bin/env python3
"""Where this project's Claude Code sessions spend tokens and time.

    python3 -I .claude/skills/session-audit/audit.py [--since YYYY-MM-DD]
        [--until YYYY-MM-DD] [--exclude SESSION_ID ...] [--top N]

Reads the transcripts Claude Code keeps under ~/.claude/projects/ for this
checkout and its worktrees, subagent and workflow logs included. Read-only;
prints a markdown report. Dollar figures are list-price estimates scaled to
the cost each session recorded itself, so treat them as approximate and
compare shares, not cents.
"""
import collections, datetime as dt, glob, json, os, re, subprocess, sys

# Opus-class list prices per token. Scaled below to what sessions recorded.
PRICE = dict(inp=5e-6, out=25e-6, cr=0.5e-6, cw1h=10e-6, cw5m=6.25e-6)
READ_RE = re.compile(r'(?:\bcat(?: -n)?|sed -n \S+|head(?: -\d+)?|tail(?: -\d+)?)\s+'
                     r'((?:[\w./-]+/)?[\w.-]+\.(?:md|go|ya?ml|json|tsx?|sh))')
POLL_RE = re.compile(r'^\s*(until |while |for [^;]*;.*\bsleep\b)', re.S)


def args():
    a = dict(since=None, until=None, exclude=set(), top=12)
    it = iter(sys.argv[1:])
    for x in it:
        if x == '--since': a['since'] = next(it)
        elif x == '--until': a['until'] = next(it)
        elif x == '--exclude': a['exclude'].add(next(it))
        elif x == '--top': a['top'] = int(next(it))
        else: sys.exit(__doc__)
    return a


def project_dirs():
    top = subprocess.run(['git', 'rev-parse', '--path-format=absolute', '--git-common-dir'],
                         capture_output=True, text=True).stdout.strip()
    main = top[:-5] if top.endswith('/.git') else os.getcwd()
    enc = re.sub(r'[/.]', '-', main)
    root = os.path.expanduser('~/.claude/projects')
    return [d for d in glob.glob(os.path.join(root, enc + '*'))
            if os.path.basename(d) == enc or os.path.basename(d).startswith(enc + '-')]


def ts(s):
    return dt.datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp()


def cost(u):
    cc = u.get('cache_creation') or {}
    c1 = cc.get('ephemeral_1h_input_tokens') or 0
    c5 = cc.get('ephemeral_5m_input_tokens') or (0 if cc else u.get('cache_creation_input_tokens') or 0)
    return ((u.get('input_tokens') or 0) * PRICE['inp'] + (u.get('output_tokens') or 0) * PRICE['out'] +
            (u.get('cache_read_input_tokens') or 0) * PRICE['cr'] + c1 * PRICE['cw1h'] + c5 * PRICE['cw5m'])


def bash_kind(cmd):
    """Rough class of a shell command, judged by its slowest part."""
    if re.search(r'\b(until|while)\b[^\n]*\bsleep\b|\bfor\b[^\n]*\bsleep\b', cmd):
        return 'poll loop (foreground wait)'
    if 'local-ci.sh' in cmd: return 'local-ci.sh'
    m = re.search(r'\bmake\s+((?:[\w-]+\s*){1,3})', cmd)
    if m: return 'make ' + ' '.join(m.group(1).split()[:3])
    for pat, name in [(r'\bgo test\b', 'go test'), (r'\b(limactl|docker|orb|vm-lab)\b', 'vm/docker'),
                      (r'\bpnpm|\bnpm\b|\bnpx\b', 'pnpm/npm'), (r'\bsleep\b', 'sleep')]:
        if re.search(pat, cmd): return name
    first = re.sub(r'^\s*(cd [^;&\n]+(&&|;)\s*)+', '', cmd).lstrip()
    if re.match(r'(cat|grep|rg|sed -n|head|tail|ls|find|wc|awk|cd )', first): return 'shell read/search'
    for pat, name in [(r'git (log|diff|show|status)', 'git read'), (r'git ', 'git write'), (r'gh ', 'gh'),
                      (r'python3?', 'python')]:
        if re.match(pat, first): return name
    return 'other'


class Sess:
    def __init__(s, path):
        s.path, s.title, s.first, s.last = path, None, None, None
        s.cost = s.calls = s.ctx_sum = 0.0
        s.c500 = 0.0
        s.base = None      # smallest context of any call: the fixed prompt
        s.cost_all = 0.0   # whole session, ignoring --since, to fit the price scale
        s.reported = None
        s.sub = 'subagents' in path
        s.meta = {}
        s.users = 0
        s.compactions = 0


def main():
    a = args()
    since = ts(a['since'] + 'T00:00:00Z') if a['since'] else 0
    until = ts(a['until'] + 'T23:59:59Z') if a['until'] else 1e12
    files = []
    for d in project_dirs():
        files += glob.glob(os.path.join(d, '**', '*.jsonl'), recursive=True)
    files = sorted(files, key=os.path.getmtime)
    seen, seen_all = set(), set()
    all_cost = collections.Counter()  # session id -> whole-session estimate, subagents included
    S = []
    tools = collections.Counter(); tool_s = collections.Counter(); tool_out = collections.Counter()
    bash = collections.Counter(); bash_s = collections.Counter()
    errors = collections.Counter()
    buckets = collections.Counter(); bucket_cost = collections.Counter()
    reread = collections.Counter(); reads_total = collections.Counter()
    for f in files:
        sid = os.path.basename(f)[:-6]
        top_sid = f.split('/subagents/')[0].rsplit('/', 1)[-1].removesuffix('.jsonl')
        if sid in a['exclude'] or top_sid in a['exclude']:
            continue
        s = Sess(f)
        mf = f[:-6] + '.meta.json'
        if s.sub and os.path.exists(mf):
            try: s.meta = json.load(open(mf))
            except Exception: pass
        m = re.search(r'workflows/(wf_[^/]+)', f)
        if m: s.meta['workflow'] = m.group(1)
        pend = {}; per_read = collections.Counter()
        for line in open(f, errors='replace'):
            try: d = json.loads(line)
            except Exception: continue
            t = d.get('type')
            if t == 'custom-title': s.title = d.get('customTitle'); continue
            if t == 'cost-state': s.reported = d.get('totalCostUSD'); continue
            if t == 'system' and d.get('subtype') == 'compact_boundary': s.compactions += 1; continue
            if t not in ('user', 'assistant') or 'timestamp' not in d: continue
            x = ts(d['timestamp'])
            if t == 'assistant':
                msg = d['message']; u = msg.get('usage') or {}
                ctx0 = (u.get('input_tokens') or 0) + (u.get('cache_read_input_tokens') or 0) + \
                       (u.get('cache_creation_input_tokens') or 0)
                if ctx0 and (s.base is None or ctx0 < s.base): s.base = ctx0
                if (f, msg.get('id')) not in seen_all:
                    seen_all.add((f, msg.get('id'))); s.cost_all += cost(u)
            if x < since or x > until: continue
            s.first = s.first or x; s.last = x
            if t == 'assistant':
                if msg.get('id') not in seen:
                    seen.add(msg.get('id'))
                    ctx = (u.get('input_tokens') or 0) + (u.get('cache_read_input_tokens') or 0) + \
                          (u.get('cache_creation_input_tokens') or 0)
                    c = cost(u)
                    s.cost += c; s.calls += 1; s.ctx_sum += ctx
                    if ctx > 500e3: s.c500 += c
                    b = min(int(ctx // 100e3), 9); buckets[b] += 1; bucket_cost[b] += c
                for b in msg.get('content', []):
                    if b.get('type') != 'tool_use': continue
                    name, inp = b['name'], b.get('input') or {}
                    tools[name] += 1
                    kind = bash_kind(inp.get('command', '')) if name == 'Bash' else None
                    if kind: bash[kind] += 1
                    cmd = inp.get('command', '') if name == 'Bash' else (
                        'cat ' + inp.get('file_path', '') if name == 'Read' else '')
                    for p in READ_RE.findall(cmd): per_read[p] += 1
                    pend[b['id']] = (name, kind, x)
            else:
                c = d.get('message', {}).get('content')
                if isinstance(c, str):
                    if not c.startswith('<') and not d.get('isMeta'): s.users += 1
                    continue
                for b in c or []:
                    if b.get('type') == 'text' and not d.get('isMeta') and not b.get('text', '').startswith('<'):
                        s.users += 1
                    if b.get('type') != 'tool_result': continue
                    p = pend.pop(b.get('tool_use_id'), None)
                    if not p: continue
                    name, kind, t0 = p
                    out = b.get('content')
                    size = len(out) if isinstance(out, str) else len(json.dumps(out))
                    tool_s[name] += x - t0; tool_out[name] += size
                    if kind: bash_s[kind] += x - t0
                    if b.get('is_error'):
                        errors[name] += 1
                        if kind: errors[kind] += 1
        for p, n in per_read.items():
            reads_total[p] += n
            if n > 3: reread[p] += n - 1
        s.top = top_sid
        all_cost[top_sid] += s.cost_all
        if s.calls: S.append(s)

    if not S:
        sys.exit('session-audit: no sessions in range')
    # A session's recorded cost includes its subagents, so fit against both.
    rep = [s for s in S if s.reported and not s.sub]
    est_rep = sum(all_cost[s.top] for s in rep)
    scale = sum(s.reported for s in rep) / est_rep if est_rep else 1.0
    usd = lambda c: c * scale
    total = sum(s.cost for s in S)
    main_s = [s for s in S if not s.sub]; subs = [s for s in S if s.sub]
    calls = sum(s.calls for s in S)
    base = sorted(s.base for s in main_s if s.base)
    base_med = base[len(base) // 2] if base else 0
    bc = sum((s.base or 0) * s.calls for s in S) * PRICE['cr']
    first = min(s.first for s in S); last = max(s.last for s in S)
    day = lambda x: dt.datetime.fromtimestamp(x, dt.timezone.utc).strftime('%Y-%m-%d')
    pct = lambda c: f'{100 * c / total:.0f}%'

    print(f'# Session audit {day(first)} to {day(last)}\n')
    print(f'{len(main_s)} sessions, {len(subs)} subagent or workflow logs, {calls:,.0f} model calls, '
          f'about **${usd(total):,.0f}** (list-price estimate x{scale:.2f}, fitted to {len(rep)} sessions\' '
          f'recorded cost).\n')
    print('## Where the spend goes\n')
    print('| Source | Share | About |')
    print('|---|---|---|')
    c500 = sum(s.c500 for s in S)
    print(f'| Calls above 500K tokens of context | {pct(c500)} | ${usd(c500):,.0f} |')
    print(f'| Subagents and workflows | {pct(sum(s.cost for s in subs))} | ${usd(sum(s.cost for s in subs)):,.0f} |')
    print(f'| Fixed prompt per call (median {base_med / 1e3:.0f}K tokens) | {pct(bc)} | ${usd(bc):,.0f} |')
    print()
    print('## Top sessions\n')
    print('| Session | Spend | Calls | Avg context | Above 500K | Hours | Prompts | Compactions |')
    print('|---|---|---|---|---|---|---|---|')
    for s in sorted(main_s, key=lambda s: -s.cost)[:a['top']]:
        name = (s.title or os.path.basename(s.path)[:8]).replace('|', '/')[:48]
        print(f'| {name} | ${usd(s.cost):,.0f} | {s.calls:,.0f} | {s.ctx_sum / s.calls / 1e3:,.0f}K | '
              f'{100 * s.c500 / s.cost if s.cost else 0:.0f}% | {(s.last - s.first) / 3600:.1f} | {s.users} | {s.compactions} |')
    print('\nA session with one prompt, hundreds of calls and an average context above 300K is a run that '
          'should have handed work to fresh subagents or sessions (`/phase --queue`).\n')
    print('## Calls by context size\n')
    print('| Context | Calls | Share of spend |')
    print('|---|---|---|')
    for b in sorted(buckets):
        print(f'| {b * 100}K{"+" if b == 9 else "-" + str(b * 100 + 100) + "K"} | {buckets[b]:,} | {pct(bucket_cost[b])} |')
    print('\n## Subagents\n')
    by = collections.defaultdict(lambda: [0, 0.0])
    for s in subs:
        k = s.meta.get('workflow') and 'workflow agents' or s.meta.get('agentType', '?')
        by[k][0] += 1; by[k][1] += s.cost
    print('| Agent type | Runs | Spend |')
    print('|---|---|---|')
    for k, (n, c) in sorted(by.items(), key=lambda x: -x[1][1]):
        print(f'| {k} | {n} | ${usd(c):,.0f} |')
    print('\n## Tools\n')
    print('| Tool | Calls | Hours waited | Output MB | Errors |')
    print('|---|---|---|---|---|')
    for k, n in tools.most_common(10):
        print(f'| {k} | {n:,} | {tool_s[k] / 3600:.1f} | {tool_out[k] / 1e6:.1f} | {errors[k]} |')
    print('\n| Bash kind | Calls | Hours waited | Errors |')
    print('|---|---|---|---|')
    for k, v in sorted(bash_s.items(), key=lambda x: -x[1])[:12]:
        print(f'| {k} | {bash[k]:,} | {v / 3600:.1f} | {errors[k]} |')
    print('\n## Files read again and again\n')
    print('Reads of the same file after its third read in one session (shell reads and Read).\n')
    print('| File | Re-reads | All reads |')
    print('|---|---|---|')
    for k, v in reread.most_common(10):
        print(f'| `{k}` | {v} | {reads_total[k]} |')


if __name__ == '__main__':
    main()
