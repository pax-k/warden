---
name: milestone
description: Start, resume or close a warden roadmap milestone (v0.3, v0.4, …) using docs/milestone-blueprint.md. Use when the user says "/milestone vX.Y", "start the next milestone", "resume v0.3", "what's next in the milestone", or "release vX.Y".
---

# Milestone

Argument: a milestone such as `v0.3` (optional; default is the lowest open GitHub milestone).

1. Read `docs/milestone-blueprint.md` in full. It is the procedure; follow it.
2. Look for `docs/milestones/<milestone>-*.md` (the brief).
   - **No brief:** run Step 0 (sync) and Step 1 (write the brief from the template), list the Step 2 gates, then stop and ask the user to approve the brief, accept or amend the ADRs, and settle scope. Do not start code.
   - **Brief exists:** re-run the Step 0 checklist quickly (fetch, milestone and issue state, merged PRs since "Last synced"), update the brief's status, progress log and "Last synced", then report which wave is current, which phases in it are unblocked, and which gates are still closed.
3. To implement a phase: hand it to `/phase <ID>` (or `/phase` to pick the next one, `/phase --wave` for a session per unblocked phase of the current wave). That skill runs Step 3 for one phase on `vX.Y/<phase-id>` from `origin/main`, in its own worktree.
4. When every phase is ticked: Steps 4–6.

Always leave to the user: accepting ADRs, tagging, and promoting packs or feeds out of monitor. Merging and pushing stay with the user too, unless the brief's Merging and Autonomy decisions say otherwise for this milestone (`/phase --auto`).
