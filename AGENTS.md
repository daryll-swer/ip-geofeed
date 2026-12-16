# Maintaining the AS149794 geofeed

This is a static publication with a monitoring tool. Optimise for correct
network data, safe recovery and a small implementation. Do not generalise
it into a platform or add another report verifier to prove trusted code ran.

## Resume here

1. Read [current work](PLANS.md), then [execution and tests](ARCHITECTURE.md).
   Consult [network safety](docs/adr/0023-network-safety.md) for external
   checks or [issue recovery](docs/adr/0024-issue-recovery.md) for results
   and notifications. The [README](README.md) is the operator guide.
2. Confirm the repository, remote, branch and worktree. Inspect
   `git status --short --branch`, `git diff`, `git diff --cached` and untracked files.
   Preserve unrelated edits. After a squash merge, compare trees and start
   new work from the accepted main SHA, not an old branch tip.
3. Identify the requested outcome, authorised actions and stopping point.
   Check the current code, workflow and relevant tests before changing
   anything. A checkpoint is evidence, not release authority.
4. Track the current task, measured results, remaining risk and next safe
   action in PLANS. Keep stable constraints here, rationale in the ADRs
   and operating procedures in the README. Never publish private history.

## Protect these behaviours

- Engineering changes do not alter `geofeed.csv`. For data work follow
  [Updating the geofeed](README.md#updating-the-geofeed). Review every
  intended difference. Preserve CRLF, postal text, canonical uniqueness,
  legitimate overlaps and the eligibility of unrouted prefixes.
- Keep blank `122.99.126.0/23` and `2400:7060::/44` plus the Singapore
  exceptions `122.99.127.0/24` and `2400:7060:1::/48` (SG, SG-05,
  Singapore, 627753) unless explicitly authorised to change them. Blank
  is intentional, not a request to inherit the parent or fill in an HQ.
- Discover references from APNIC at runtime. Support for another RIR
  needs a reviewed registration and lease model before adding its space.
  Never hardcode a download URL in validation. Check leases separately.
  Use RIPEstat `bgp-state`, never `announced-prefixes`. Check the actual
  distinct AS149794 origins, not a list derived from the CSV. Keep
  deduplication and canonical ordering in [routing](src/ip_geofeed/routing.py).
  Test repeated peer observations at the RIS input, not by handing an
  impossible duplicate snapshot to the audit.
- Preserve HTTPS port 443 at every hop, APNIC WHOIS on port 43,
  bounded credential-free external checks, DNS and TLS controls,
  fresh publication bodies and confirmation of the accepted revision.
  No network-dependent acceptance of a PR's data, privileged PR jobs,
  persisted checkout credentials or bypasses of protected `validate`.
- Keep issue access in the trusted writer. No live issue experiments.
  It must not load geography data or run audit operations. Recovery
  depends on both current verified results, never on diagnostic wording.
  Missing evidence cannot become a pass.
- No credentials, private URLs, local paths, customer details, raw
  responses or arbitrary exception text in public artefacts or logs.

## Make and verify a change

Name the supported failure, expected outcome and behaviour that must not
change. Reproduce defects first where practical. Prefer a test through the
affected entry point, with offline fixtures and a positive control. Keep
tests of operator behaviour, not historical implementation details or a
fixed count of today's rows. Use the existing pinned dependencies and
strict launcher; do not install tools globally.

From the root, after [setup](README.md#1-create-a-branch)
and confirming that `origin/main` is the actual base:

```sh
./geofeed validate --check
./geofeed compare --base-revision="$(git rev-parse origin/main)"
./geofeed check
git diff --check
git diff --cached --check
```

Plain `./geofeed validate` can rewrite the local CSV. Use it only for an
authorised data edit, before staging. Inspect the byte diff afterwards.
Use `--check` for CI, reviews and engineering changes. Neither validation
mode verifies real-world city names, postal codes or geographic intent.

The [offline validator](src/ip_geofeed/feed/comparison.py) must reject
every row warning and require a final CRLF in every `validate` invocation
before any repair is written. Explicit file or policy arguments, a different
working directory or the presence of `CI` or `GITHUB_ACTIONS` disable repair.
Keep this policy out of the shared parser. Test the real CLI with canonical
and repairable bytes, verify rejection leaves the file intact, and check
comparison and live results separately.
The real-feed acceptance test checks policy; it does not define it.

For focused runs use `./geofeed test unit properties acceptance` or select
a subset. A focused run does not replace `check`. Inspect the public diff
and new files manually; the pattern scan is limited. For a non-data change
compare the CSV with the base Git blob, including line endings. For a data
change record the newly approved bytes; an old digest is not a permanent
constraint on the operator.

When changing a limit or diagnostic, check its source, public encoding,
decoder, renderer and actual issue decision together. Test the boundary
and an interrupted case. Do not infer completion from the presence or
absence of findings. Keep documentation and examples in step with the CLI.
Write the README in a neutral operator voice. Explain what can go wrong
and why each external source matters to AS149794. Keep implementation
details and log fields in the architecture guide.

## Release and stop conditions

Use protected independent review for consequential design/security work
and independent final verification. Allow at most one targeted remediation
recheck per review. Stop for unresolved material defects, unavailable
required controls, extra dependencies, changed scope or exhausted review
budget. Record lower risks for a decision; style suggestions do not start
a new review cycle. Never self-approve a release.

With explicit release authority, use a protected PR. Verify the tested
tree matches the reviewed candidate, and the accepted tree matches that
tree. After merging, follow [publication verification](README.md#5-verify-the-merged-change).
Inspect APNIC coverage, distinct origin results, publication bytes,
attempt identity and the actual issue action. Record what was observed
and any missing evidence. If rollback is required, revert the affected
change through a protected PR, keeping producer and reader compatible.
