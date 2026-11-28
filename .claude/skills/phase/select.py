#!/usr/bin/env python3
"""Steps 0-1 of /phase as one command: which phases of a milestone are done,
claimed, blocked or startable.

    python3 -I .claude/skills/phase/select.py [vX.Y] [--json]

Reads the milestone brief from origin/main (run `git fetch` first), GitHub
issues and PRs through `gh`, local branches and worktrees, and the claims in
$MAIN/.claude/runs/claims/. Read-only. It does not see live sessions: check
`list_sessions` for the startable pick before claiming it.

Statuses:
  done       issue closed, or a merged PR titled "<ID>:"
  claimed    open PR "<ID>:", a <milestone>/<id> branch, a worktree named
             <id>, or a claim directory
  blocked    a dependency is not done, or a gate the brief ties to this
             phase ("Blocks <ID>") is unticked
  startable  none of the above
  judge      startable except for items the script can't decide (an "or"
             dependency, groundwork, a free-text gate); listed in "check"

Gates the brief lists under "Rechecked when each phase starts" or "Open
questions settled ... in the phase plan" never block selection; step 3 and
the plan handle them.
"""
import json, os, re, subprocess, sys

ID_RE = r'[A-Z][0-9]+[a-z]?'


def sh(*args, check=True):
    r = subprocess.run(args, capture_output=True, text=True)
    if check and r.returncode != 0:
        sys.exit(f'select: {" ".join(args)} failed: {r.stderr.strip()}')
    return r.stdout


def version_key(title):
    m = re.match(r'v(\d+)\.(\d+)', title or '')
    return (int(m.group(1)), int(m.group(2))) if m else (999, 999)


def main_root():
    d = sh('git', 'rev-parse', '--path-format=absolute', '--git-common-dir').strip()
    return d[:-len('/.git')] if d.endswith('/.git') else os.path.dirname(d)


def section(lines, title):
    """Lines of the '## <title>' section."""
    out, on = [], False
    for ln in lines:
        if ln.startswith('## '):
            on = ln[3:].strip().lower().startswith(title.lower())
            continue
        if on:
            out.append(ln)
    return out


def cells(row):
    return [c.strip() for c in row.strip().strip('|').split('|')]


def parse_phases(lines):
    rows, head = [], None
    for ln in section(lines, 'Phases'):
        if not ln.startswith('|'):
            continue
        c = cells(ln)
        if head is None:
            head = [h.lower() for h in c]
            continue
        if set(ln.replace('|', '').strip()) <= set('-: '):
            continue
        r = dict(zip(head, c))
        first = r.get('id', '').split()[0] if r.get('id') else ''
        issue = re.search(r'#(\d+)', r.get('issue', ''))
        issue = int(issue.group(1)) if issue else None
        pid = first if re.fullmatch(ID_RE, first) else (f'#{issue}' if issue else first)
        wave = re.match(r'\d+', r.get('wave', ''))
        rows.append(dict(id=pid, name=r.get('id', ''), issue=issue,
                         wave=int(wave.group()) if wave else 99,
                         depends=r.get('depends on', '—'), gate=r.get('gate', '—')))
    return rows


def parse_gates(lines):
    """Read the brief's Gates section.

    Returns (blocks, recheck_ids, plan_ids): blocks maps a phase ID to the
    (ticked, text) of each gate line that says "Blocks <ID>"; recheck_ids are
    phases named in the "Rechecked when each phase starts" list; plan_ids are
    phases named in the "Open questions settled ... in the phase plan" list.
    Neither of the last two blocks selection.
    """
    blocks, recheck_ids, plan_ids, mode = {}, set(), set(), 'gates'
    for ln in section(lines, 'Gates'):
        low = ln.lower()
        if low.startswith('rechecked when'):
            mode = 'recheck'
        elif low.startswith('open questions'):
            mode = 'plan'
        m = re.match(r'\s*- (?:\[([ xX])\] )?(.*)', ln)
        if not m:
            continue
        ticked, text = (m.group(1) or '').lower() == 'x', m.group(2)
        named = set(re.findall(ID_RE, ' '.join(re.findall(r'\*\*([^*]+)\*\*', text))))
        if mode == 'recheck':
            recheck_ids |= named
        elif mode == 'plan':
            plan_ids |= named
        elif m.group(1) is not None:
            short = re.sub(r'\*\*', '', text)
            short = short.split('. ')[0][:80]
            for b in re.finditer(r'Blocks ([^.]*)', text):
                for pid in re.findall(ID_RE + r'|#\d+', b.group(1)):
                    if (ticked, short) not in blocks.setdefault(pid, []):
                        blocks[pid].append((ticked, short))
    return blocks, recheck_ids, plan_ids


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    as_json = '--json' in sys.argv
    MAIN = main_root()

    if args:
        ms_name = args[0]
    else:
        ms = json.loads(sh('gh', 'api', 'repos/{owner}/{repo}/milestones?state=open&per_page=100'))
        if not ms:
            sys.exit('select: no open milestone')
        ms_name = re.match(r'v\d+\.\d+', min((m['title'] for m in ms), key=version_key)).group()

    briefs = [p for p in sh('git', '-C', MAIN, 'ls-tree', '--name-only', 'origin/main', 'docs/milestones/').split()
              if os.path.basename(p).startswith(ms_name + '-')]
    if not briefs:
        sys.exit(f'select: no brief docs/milestones/{ms_name}-*.md on origin/main; run /milestone {ms_name}')
    brief = briefs[0]
    lines = sh('git', '-C', MAIN, 'show', f'origin/main:{brief}').split('\n')
    rows = parse_phases(lines)
    if not rows:
        sys.exit(f'select: {brief} has no Phases table')
    blocks, recheck_ids, plan_ids = parse_gates(lines)

    issues = {i['number']: i['state'] for i in json.loads(
        sh('gh', 'issue', 'list', '--state', 'all', '--limit', '2000', '--json', 'number,state'))}
    prs = json.loads(sh('gh', 'pr', 'list', '--state', 'all', '--limit', '1000',
                        '--json', 'number,title,state,headRefName'))
    branches = sh('git', '-C', MAIN, 'branch', '-a', '--format=%(refname:short)').split()
    worktrees = [ln.split()[1] for ln in sh('git', '-C', MAIN, 'worktree', 'list', '--porcelain').split('\n')
                 if ln.startswith('worktree ')]
    claims_dir = os.path.join(MAIN, '.claude', 'runs', 'claims')
    claims = set(os.listdir(claims_dir)) if os.path.isdir(claims_dir) else set()

    def pr_with(pid, state):
        pre = (pid + ':', pid + ',', pid + ' ')
        return [p for p in prs if p['state'] == state and p['title'].startswith(pre)
                and re.fullmatch(ID_RE, pid)]

    by_id = {r['id']: r for r in rows}
    by_issue = {r['issue']: r for r in rows if r['issue']}

    def is_done(pid):
        """True, False, or None when unknown."""
        if pid.startswith('#'):
            st = issues.get(int(pid[1:]))
            return None if st is None else st == 'CLOSED'
        r = by_id.get(pid)
        if r and r['issue'] and issues.get(r['issue']) == 'CLOSED':
            return True
        if pr_with(pid, 'MERGED'):
            return True
        if r:
            return False
        return None  # phase of another milestone with no merged PR seen

    for r in rows:
        r['done'] = bool(is_done(r['id']))
    for r in rows:
        pid, low = r['id'], r['id'].lower().lstrip('#')
        why_claimed = []
        if not r['done']:
            if pr_with(pid, 'OPEN'):
                why_claimed.append('open PR #%d' % pr_with(pid, 'OPEN')[0]['number'])
            for b in branches:
                if re.search(rf'(^|/){re.escape(ms_name)}/{re.escape(low)}(-|$)', b):
                    why_claimed.append('branch ' + b)
                    break
            for w in worktrees:
                if os.path.basename(w) in (low, f'{low}'.replace('#', '')):
                    why_claimed.append('worktree ' + w)
            if pid in claims or low in claims:
                why_claimed.append('claim dir')
        blocked, check = [], []
        for tok in re.split(r'[,;]', r['depends']):
            tok = tok.strip()
            if not tok or tok in ('—', '-') or tok.lower().startswith('lands with'):
                continue
            if '✓' in tok:
                continue
            if ' or ' in tok or tok.lower().startswith('groundwork'):
                check.append('depends: ' + tok)
                continue
            m = re.search(ID_RE + r'|#\d+', tok)
            if not m:
                check.append('depends: ' + tok)
                continue
            dep = m.group()
            if dep.startswith('#') and int(dep[1:]) in by_issue:
                dep = by_issue[int(dep[1:])]['id']
            d = is_done(dep)
            if d is None:
                check.append(f'depends: {tok} (status unknown)')
            elif not d:
                blocked.append(dep + (' (file order)' if '→' in tok else ''))
        gate_hits = blocks.get(r['id'], []) + (blocks.get(f"#{r['issue']}", []) if r['issue'] else [])
        for ticked, text in gate_hits:
            if not ticked:
                blocked.append('gate: ' + text)
        g = r['gate']
        if g not in ('—', '-', '') and not gate_hits:
            if 'recheck' in g.lower() or r['id'] in recheck_ids:
                r['recheck'] = g
            elif r['id'] in plan_ids:
                r['recheck'] = g + ' (settled in the phase plan)'
            else:
                check.append('gate: ' + re.sub(r'\*\*', '', g))
        r['claimed'] = why_claimed
        r['blocked'] = blocked
        r['check'] = check
        if r['done']:
            r['status'] = 'done'
        elif why_claimed:
            r['status'] = 'claimed'
        elif blocked:
            r['status'] = 'blocked'
        elif check:
            r['status'] = 'judge'
        else:
            r['status'] = 'startable'

    open_waves = sorted({r['wave'] for r in rows if r['status'] in ('startable', 'judge')})
    wave = open_waves[0] if open_waves else None
    if as_json:
        print(json.dumps(dict(milestone=ms_name, brief=brief, wave=wave, phases=rows), indent=1))
        return

    print(f'milestone {ms_name}  brief {brief}  earliest wave with a startable phase: {wave or "none"}')
    counts = {}
    for r in rows:
        counts[r['status']] = counts.get(r['status'], 0) + 1
    print('counts: ' + ', '.join(f'{k} {v}' for k, v in sorted(counts.items())))
    print()
    print('| ID | Issue | Wave | Status | Why |')
    print('|---|---|---|---|---|')
    for r in sorted(rows, key=lambda r: (r['wave'], r['status'] != 'startable', r['id'])):
        if r['status'] == 'done':
            continue
        why = '; '.join(r['claimed'] or r['blocked'] or r['check'])
        if r.get('recheck'):
            why = (why + '; ' if why else '') + 'at phase start: ' + r['recheck']
        print(f"| {r['id']} | #{r['issue'] or '?'} | {r['wave']} | {r['status']} | {why} |")
    done = [r['id'] for r in rows if r['status'] == 'done']
    print(f"\ndone ({len(done)}): {', '.join(done) or 'none'}")
    print('\nNext: read the Waves section for hints '
          f'(scripts/doc-section.sh {brief} Waves) and check live sessions before claiming.')


if __name__ == '__main__':
    main()
