---
name: session-audit
description: Report where this project's Claude Code sessions spent tokens and time - spend per session, calls at large context sizes, subagent and workflow spend, the fixed prompt cost per call, foreground polling, files read again and again - and say what to change. Use when the user says "/session-audit", "where do we waste tokens", "why was that run so expensive", "check the cost of the last run", or after an unattended run to see whether the queue kept contexts small.
---

# Session audit

Reads the transcripts Claude Code keeps for this checkout and its worktrees
(`~/.claude/projects/<encoded path>*`, subagent and workflow logs included)
and prints a markdown report. Read-only. Nothing leaves this Mac.

Arguments (all optional): `--since YYYY-MM-DD`, `--until YYYY-MM-DD`,
`--top N` (sessions listed, default 12).

## Steps

1. Run the script, excluding this session (its id is the scratchpad's last
   path element):

   ```bash
   python3 -I "$MAIN/.claude/skills/session-audit/audit.py" --exclude <this session id> [--since …] [--until …] >| "$SCRATCH/audit.md"
   ```

   `$MAIN` is the main checkout's root. Read `$SCRATCH/audit.md`; don't read
   the transcripts yourself. They run to hundreds of MB.

2. Say what the numbers mean, in this order, and only where the report shows
   it:
   - **Long contexts.** Calls above 300–500K tokens cost several times a
     call at 100K. A session with one prompt and hundreds of calls at a high
     average context is a run that should have used `/phase --queue` (one
     fresh subagent per phase) or ended and started fresh.
   - **Subagents.** Spend by agent type. Fact-finding should run as
     `warden-explore` (Sonnet) and one-claim checks as `warden-verify`
     (Haiku); `general-purpose` and `Explore` there run on the session's
     model.
   - **Fixed prompt.** The smallest context any call had, paid again on
     every call. Above about 80K, connectors and tools this project doesn't
     use are the usual cause; they're turned off in the app's connector
     settings.
   - **Foreground polling.** Hours in `until … sleep` loops: those waits
     should run with `run_in_background`.
   - **Re-reads.** Files read again and again in one session: candidates for
     splitting, a shorter index, or `scripts/doc-section.sh`.

3. Give the user the totals, the top three causes with their share, and one
   concrete change for each. Offer the full report file. Don't publish it;
   session titles and prompts can be private.

## Limits

- Dollars are list-price estimates fitted to the cost each session recorded
  (which includes its subagents). A session resumed after compaction may
  record only part of its cost, so the fit can run low. Compare shares, not
  cents.
- A forked session repeats its parent's messages; the script counts each
  model call once, under the first file that has it.
- Tool wait times are the gap between a call and its result, so a command
  the user took a while to approve counts as waiting.
