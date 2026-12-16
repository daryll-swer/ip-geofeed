# AS149794 maintenance checkpoint

## Operator consistency: candidate ready for review

Routing now returns ordered, distinct origins directly to the audit.
All `validate` paths require the final CRLF. Only bare local validation
can repair it. Comparison and live parsing are unchanged. The
[operator guide](README.md) explains the separate roles of APNIC,
RIPEstat and the public download.

On PR #48's code, seven read-only cases accepted an unterminated file.
The new checks reject it without writing. Two peers reporting one prefix
triggered one RPKI request in the offline fixture. Local validation and
comparison passed. The strict offline worker passed 293 tests (247 unit,
17 property, 29 acceptance); Ruff, formatting, strict mypy, actionlint
and the limited secret scan passed. The CSV matches the accepted blob.

## Current production: 2026-12-16, verified

[PR #48](https://github.com/daryll-swer/ip-geofeed/pull/48) was squash
merged through the protected GitHub CLI flow as
`84484028764eb8d401c31c12107dd9551bb5625e`. Protected independent
review found no material defects. The [PR check](https://github.com/daryll-swer/ip-geofeed/actions/runs/49779491956)
and [main validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49779930987)
passed all 289 tests on reviewed tree
`e902a3592a80dbb4198156958a362e4294a0f4a3`. Branch protections were
unchanged. The operator URL returned a 301 to the expected raw
URL. Both downloads matched the accepted blob: 425 bytes, 11 CRLF lines,
nine rows, SHA-256
`2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`.
These are observations, not permanent requirements for future data edits.

[Live checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49779931818)
attempt 1: both reports matched the accepted SHA and attempt. Audit
passed (9/9 APNIC, 1/1 feed, 7/7 RPKI). Publication stopped before
discovery with `publication-currency-unavailable` (exit 2). The runner
rejected a resolved endpoint for api.github.com (`non-public-address`,
`main-ref`, no HTTP status). The address and underlying cause are
unknown. The writer confirmed `issue-reopened` on the bot-owned
[#14](https://github.com/daryll-swer/ip-geofeed/issues/14).

The full [GitHub CLI rerun, attempt 2](https://github.com/daryll-swer/ip-geofeed/actions/runs/49779931818/attempts/2)
passed all four jobs on the same main SHA. Both reports were complete
passes for this run and attempt: 9/9 APNIC checks and 1/1 managed feed
in each, plus 7/7 valid observed origins in the audit. All three main
reference checks returned HTTP 200. The [writer](https://github.com/daryll-swer/ip-geofeed/actions/runs/49779931818/job/153363406700)
reported `issue-closed`. GitHub confirmed that `github-actions[bot]`
closed #14 as completed at 11:00:11 UTC during reconciliation.

## Next action

Require protected independent review, then verify the PR's required
`validate` check on the reviewed tree. Merge requires separate authority.
After an authorised merge, [verify production](README.md#5-verify-the-merged-change).
If the address rejection recurs, investigate the runner's resolution evidence
without relaxing public address checks.

Continue [weekly monitoring](README.md#understanding-live-checks).
Unsigned data, partial route visibility and non-atomic issue updates
remain [known limitations](docs/adr/0024-issue-recovery.md).
