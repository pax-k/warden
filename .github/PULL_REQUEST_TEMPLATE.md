<!--
Title: a phase ID from docs/*-plan.md ("Q2: ..."), or start with docs:, web:, ci: or fix:.
Security issues go through SECURITY.md, not a pull request.
-->

## What and why

<!-- What this changes, and why. One or two short paragraphs. -->

## Linked issue

<!-- "Closes #123", or "none" for a small fix or docs change. -->

## Checks run

<!-- The commands you ran and that they exited 0. See "Checks to run" in CONTRIBUTING.md. -->

- [ ] `make vet test`
- [ ] `make cross check-types`
- [ ] `make lint` (if `golangci-lint` is installed)
- [ ] `make web-check` (frontend change)
- [ ] `make itest` / `make smoke` (nftables, enforcer or two-process code)
- [ ] other:

## Not run

<!-- Checks that apply to this change but you could not run, and why (no Docker, no Linux, no Node). Write "none" if you ran them all. -->

## CHANGELOG

- [ ] Yes: user-visible, added under `## Unreleased` in CHANGELOG.md
- [ ] No: not user-visible

## Sign-off

- [ ] Every commit has a `Signed-off-by` line (`git commit -s`) that matches its author, under the [DCO](https://developercertificate.org).
