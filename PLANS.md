# Balanced geofeed migration

## Checkpoint

Verified baseline: [PR 44](https://github.com/daryll-swer/ip-geofeed/pull/44)
on `498c648addb0ed1f6923a4ad7a5bdc0e5bf82aff`.
[Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49757077878)
and [live checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49757077864)
passed. Nine rows, one managed publication and seven valid observed
origins. Issue #14 remained closed.

- Foundations: 901 offline tests and previous coverage gates passed.
  Common scenarios, EAFNOSUPPORT fallback, download deadlines,
  sanitised diagnostics and leaked-thread detection.
- Balanced replacement: local validation, comparison, strict interpreter,
  Ruff, mypy, actionlint and limited pattern checks passed. No added
  dependencies. Both local candidates use the same pinned tools.
- Protected design packet:
  `5cd1bd6640d030af211b8f4b164b42c638e885ce7736aebdf68180a04c73f840`.
  Addressed direct work identity, expiry and the credential boundary.
  Pre- and post-write guards detect but cannot prevent a concurrent
  ref change during the GitHub PATCH.

Preserve `geofeed.csv` at 425 bytes, 11 CRLF lines, nine rows and SHA-256
`2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`
during this migration. Retain the unfinished prior collector patch only
in its separate checkout. Never include it in these changes.

## Local verification

262 offline tests passed (226 unit, 17 property, 19 acceptance).
Protected implementation review covered selected sources, not every file:
`e36c256c03e82b9c765be759d09c19599a52da8da4efe38d6dfedeed0060b295`.
Both findings reproduced. Revision checks now follow elapsed time,
with one reserved final confirmation. Transport setup failure returns
an incomplete result before inspecting any checks. The single targeted
recheck confirmed both fixes:
`7e96356098e170fb648dc2c50d6dbbed104bf535ef687c86b8ee2ce2f613323b`.

Local fixtures also verified CLI and adapter handling of a 4,096-URL
count and retention of input warnings on both startup exception paths.
These were offline simulations, not hosted runs. Clean bootstrap on
macOS arm64 and comparison with the accepted baseline passed.
No further general review cycle is planned.

## Regression scope

The common operator scenarios run with both implementations. Retain
coverage of input/ISO, local Git and resource limits, actual registration
splits and leases, distinct route origins, discovery interruption, retries,
replaced sweeps, stale and malformed handoffs and ambiguous issue updates.
The cutover removes tests of packed receipts, private collector sequences,
delegation solvers, historical test identity and custom coverage machinery.
Their mechanisms no longer ship. See [architecture](ARCHITECTURE.md).

## Release gates

Foundations is complete. The cutover is based on the accepted baseline
above. All non-Markdown files match the reviewed replacement. Only the
release checkpoint changed during preparation. Require the protected
`validate` check on the exact tree, including clean Linux bootstrap.
PRs now run offline validation only. Confirm deployment from the two
main push runs on the accepted SHA, not from a successful PR check.

Before each release verify exact reviewed inputs, protections, accepted
tree and clean bootstrap on supported platforms. After each release inspect
both production workflows, authority, RPKI, both publication endpoints and
issue reconciliation. Stop on unresolved material findings or changed
scope. Use protected revert PRs; never revert only one side of a handoff.
