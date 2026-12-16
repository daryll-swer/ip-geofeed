# Maintaining the AS149794 geofeed

Read this file, [current work](PLANS.md), then [architecture](ARCHITECTURE.md)
and only the relevant decision. Inspect branch, status, untracked files,
diff and actual implementation. Verify the accepted remote SHA before
release. Do not assume a historical plan or review grants authority.

## Invariants

- Never change geofeed data as a side effect of engineering work. Preserve
  CRLF, postal values, canonical uniqueness and nested prefixes.
- Preserve blank `122.99.126.0/23` and `2400:7060::/44`. Keep their
  Singapore exceptions `122.99.127.0/24` and `2400:7060:1::/48`
  (SG-05, 627753). Do not infer an HQ or inherit a covering location.
- Runtime APNIC authority, including third-party lease scope, is distinct
  from routing. Check actual RIPEstat `bgp-state` origins, never
  `announced-prefixes`. Do not require a route for every row.
- Never hardcode the operator URL in validation. No secrets, private
  endpoints, contact dumps, local paths or raw responses in public output.
- Preserve strict protected `validate`, offline PRs and exact trusted-main
  gates. No privileged PRs, stored checkout credentials or live issue tests.

## Verification

Use the [README](README.md) commands and `git diff --check`. For focused
offline checks run `./geofeed test unit properties acceptance` or select
one of those suites. Use the pinned tools inside `.tooling/` only.
Check the approved CSV digest against both Git and the working file.
Inspect new files as well as tracked diffs: the pattern scan is limited.

For a changed behaviour, identify the operator requirement, trusted
inputs, reachable failure and expected result. Test the public path
and the failure that would matter. Keep recovery independent of text.
The issue writer must not load geography data or contact feed sources.
Retire tests with removed mechanisms; retain their relevant behaviours.

Use a protected independent design/security review and an independent
final verification, with at most one targeted recheck each. Stop for
material unresolved risk, budget exhaustion, new dependencies or changed
operational scope. Record accepted lower risks rather than starting a
new review cycle. Never self-approve release.

## Release

Update the checkpoint, review the exact diff and require explicit authority
for publishing. Check protected CI on the reviewed candidate tree and
verify the accepted main tree. Inspect both operational results, the issue
action, APNIC coverage, observed routes and RPKI checks, and actual bytes
from both documented URLs. Never bypass a check to force recovery.
Roll back through a protected revert PR for the entire affected change.
