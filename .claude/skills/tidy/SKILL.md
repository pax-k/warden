---
name: tidy
description: Bring the warden repo back to a clean slate after long or parallel coding sessions. Removes merged branches and worktrees, aligns roadmap, plans, milestone briefs, GitHub issues and milestones with what is actually on main, checks CHANGELOG, docs and CLAUDE.md files against the code, and runs the full verification matrix. Use when the user says "/tidy", "clean up", "clean slate", "align the docs", "prune branches", or after a session that merged several PRs.
---

# Tidy

Arguments (all optional):
- a scope: `git`, `tracking`, `docs`, `verify`, or `all` (default `all`);
- `--audit`: report only; change nothing, ask nothing;
- `--since <ref>`: how far back to look. Default: the merge commit of the last
  `docs: tidy` PR on main (`git log --grep '^docs: tidy' -1 origin/main`), else the
  last release tag.

The order matters: inventory first, then verify in the background, then audit,
then **one** approval for everything that deletes or touches GitHub, then fix,
then one PR. Never fix code in the tidy PR; a failing test or a code-level gap
becomes its own `fix:` issue or PR.

## Rules for this skill

- **Other sessions share this checkout and its worktrees.** Before removing a
  worktree, check `mcp__ccd_session_mgmt__list_sessions` and skip any worktree
  a running or waiting session uses. Stage files by path, never `git add -A`.
- **Delete only what is provably on main.** Verdicts `merged` and `absorbed`
  from `inventory.sh` are safe. Everything else is reported, not deleted;
  `new` is a branch another session just cut.
- **Main moves while you work.** Fetch again before the approval table and
  before applying; if `origin/main` moved, re-run the inventory and the
  verification on the new head and recheck findings in the files it touched.
- **Never `--force`**, except to remove your own scratch verification
  worktree (`check-types` writes into it). `git worktree remove` without
  `--force`; a worktree with changes is reported. Use `git branch -D` only for `merged`/`absorbed`
  branches (squash merges make `-d` refuse them).
- **Pushing is the user's.** Deleting remote branches, closing or re-milestoning
  issues, and editing PR or milestone state go in the approval list. Do them
  only on an explicit yes in this turn, then report each one.
- **The code wins.** When a doc, plan or issue disagrees with `main`, fix the
  doc. Don't trust a ✅: grep for the package, command or config key.
- Use `>|` for temp files (zsh `noclobber`). Put them in the scratchpad.

## 1. Inventory (read-only)

```bash
git fetch --prune origin
```

```bash
.claude/skills/tidy/inventory.sh | column -t -s $'\t'
```

Also collect:
- `git status --porcelain` on main and `git log --oneline origin/main..main`
  (local commits that were never pushed);
- `gh pr list --state open`, and PRs merged since `--since`;
- `gh api 'repos/{owner}/{repo}/milestones?state=all'` and
  `gh issue list --state all --limit 300 --json number,title,state,milestone,closedAt`;
- running sessions (`list_sessions`), so you know which worktrees are live.
  A session's `cwd` is often the main checkout, not its worktree, so also
  treat a worktree as live when a file in it changed in the last two hours
  (`find <path> -newermt '-2 hours' -not -path '*/.git/*' | head -1`).

## 2. Verify (start now, in the background)

Run on a clean copy of `origin/main` (a temporary worktree in the scratchpad,
removed at the end), so another session's edits on main don't break the result.

| Always | `make vet test cross check-types` |
|---|---|
| `golangci-lint` installed | `make lint` |
| `web/` changed since `--since` | `make web-check` |
| `internal/enforcer`, nftables or two-process code changed, and Docker or OrbStack runs | `make itest smoke` |
| `rules/` or `packs/` changed | `make build`, then `./bin/warden rules test --pack FILE --fixtures` per changed pack and `./bin/warden rules coverage` |
| Always | `go test ./internal/replay` (golden unchanged) |

Run `make vm-lab` only if the user asks; it is slow. Record each command and its
result for the report. A failure is a finding, not something to patch here.
Judge each command by its exit status.

**If main doesn't build** (`vet`, `test` or `cross` fails), tell the user at
once, before the audit finishes; every other session is building on it. Check
`gh pr list --state open` for a fix another session already opened before
proposing your own. A PR that merged from a base older than a sibling PR is
the usual cause: compare `git merge-base` of its head with main.

Also check that CI runs at all: `gh run list -L 10 --json conclusion`. If every
run ends in `startup_failure`, say so; nothing on main has been checked by CI.

## 3. Audit

Do these as parallel `warden-explore` subagents (read-only, Sonnet) when the
scope is `all`. A finding that needs only a yes/no check against main goes to
a `warden-verify` agent (Haiku), one claim each. Give
each one the `--since` range and ask for findings as
`file:line | what is wrong | what main shows | proposed fix`.

**A. Tracking** (the blueprint's Step 0 checklist, for every open milestone,
not just one):
- roadmap sections ↔ each `docs/*-plan.md` "Order and milestones" table ↔
  GitHub milestones and issues ↔ `docs/milestones/*.md` briefs: same IDs, same
  milestone, same status;
- an issue still open whose PR merged (`Closes #N` missed); an issue closed
  with no merged PR; a phase with no issue or two; an issue in no milestone;
- a phase marked done whose code isn't on main, or code on main whose phase is
  still open;
- briefs: phase table, progress log and "Last synced" match the merged PRs;
- duplicate or colliding phase IDs across plans.

**B. Docs and instructions:**
- CHANGELOG `## Unreleased` names every user-visible PR merged since the last
  release;
- `install.md`, `rules.md`, `policy.md`, `failure-modes.md` and
  `deploy/warden.example.yaml` cover new config keys, commands, metrics and
  failure paths (grep the code for each one added since `--since`);
- relative links resolve; every `file:line` in `docs/` still points at the code
  it describes;
- ADR statuses are current; nothing depends on a `proposed` ADR without saying so;
- `architecture.md` "Planned" sections that have shipped;
- each `CLAUDE.md` (root, `web/`, `internal/enforcer/`, `modules/`, `rules/`):
  every command exists in the `Makefile` or `package.json`, every path in the
  layout table exists, the generated-file list is complete.

**C. Session lessons** (for CLAUDE.md and memory):
- Read the PRs merged since `--since` and their review threads. Look for a
  mistake that happened twice, or a fix that undid an earlier session's
  choice. Each one that a written rule would have prevented is a candidate
  line for the nearest CLAUDE.md. Keep it short and specific; don't restate
  what the code or an existing doc already says.
- Check the memory index for entries that are now stale or wrong.

## 4. Approval (one question)

Show one table, grouped, with a count per group:

1. **Local cleanup:** worktrees to remove and local branches to delete
   (`merged` / `absorbed`, not used by a live session).
2. **Needs your call:** `merged+extra`, `closed`, `local-only`, dirty worktrees,
   unpushed commits on main. For each, say what the extra commits are
   (`git log --oneline origin/main..<branch>`) and suggest keep, open a PR, or drop.
3. **GitHub:** remote branches to delete, issues to close or move, milestone
   fixes. Each line names the issue or branch and the reason.
4. **Repo edits:** the doc, tracking and CLAUDE.md fixes for the tidy PR.
5. **Failures:** verification failures and code gaps, each with a proposed
   `fix:` issue.

Ask once (AskUserQuestion): apply all, apply local and repo only, or audit
only. Items in group 2 get their own multi-select question in the same call. With `--audit`, stop after printing the table.

## 5. Apply

- Local cleanup: `git worktree remove <path>` then `git branch -D <branch>`,
  one at a time, and `git worktree prune` at the end. Worktrees the desktop app
  created can also go through `mcp__ccd_host__clean_up_worktrees`.
- Repo edits: on `docs/tidy-YYYY-MM-DD` from `origin/main`, in a worktree.
  Commit by area (tracking, docs, CLAUDE.md). Run `make vet test` again if any
  Go file or generated type changed. Open the PR titled
  `docs: tidy YYYY-MM-DD` with the report below as its body. Don't merge it.
- GitHub changes: only the approved ones; `gh issue close N --comment "<PR or reason>"`,
  `gh issue edit N --milestone "<name>"`, `git push origin --delete <branch>`.
- Failures: open one issue each, or a `fix:` PR on its own branch if the user
  said so. Check again for a duplicate fix PR right before opening yours.
- Memory: update or delete the stale entries found in 3C.

## 6. Report

End with a short scorecard (it is also the PR body):

```markdown
## Tidy YYYY-MM-DD (since <ref>)
- Git: removed N worktrees, M local branches, K remote branches. Kept: <list and why>.
- Tracking: <issues closed or moved, briefs and plans updated>.
- Docs: <pages fixed>. CLAUDE.md: <lines added or changed, and the lesson behind each>.
- Verification on <sha>: <command → result, one line each>.
- Left open: <failures and decisions, with issue numbers>.
```

A clean run says "nothing to do" in each line. That is the goal.
