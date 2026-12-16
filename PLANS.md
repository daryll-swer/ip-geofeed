# AS149794 maintenance checkpoint

## Publication policy and operator guidance

Based on PR #47. Both offline validation modes now reject row warnings
before any local write. The shared parser, advisory comparison and live
results are unchanged. Removed unused observation and run helpers and
the unused HTTPS port override. The [operator guide](README.md) covers
the APNIC scope, update procedure and live checks.

Before the change, all five warning classes returned success in both
modes and allowed formatting repairs. The 15 corresponding CLI cases
now fail without a write. Valid repairs remain idempotent. The offline
suite passed 289 tests (245 unit, 17 property, 27 acceptance), Ruff,
strict mypy, actionlint and the limited secret scan.

## Last verified production checkpoint: 2026-12-16

[PR #47](https://github.com/daryll-swer/ip-geofeed/pull/47) merged as
`c40f95db6856f2ab0a73d2fd0e5dc64ec86c3986` through the protected
GitHub CLI flow. The [PR check](https://github.com/daryll-swer/ip-geofeed/actions/runs/49772706487)
and accepted revision matched reviewed tree
`7622f100837ce83e5f5d9cd3c356df0171e17fd9`. The required `validate`
check and main protection settings were unchanged.

[Production validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49773068995)
passed 285 tests with read-only validation. Both reports from
[live checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49773068718)
matched the accepted SHA and attempt 1: complete passes, nine APNIC
prefix checks, one managed feed and seven valid observed origins. The writer
reported `issue-unchanged`; the verified bot-owned #14 remained closed.
These are observations, not future count requirements.

The operator URL returned 301 to the expected raw URL. Both downloads
matched the accepted blob: 425 bytes, 11 CRLF lines, nine rows, SHA-256
`2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`.
Keep these bytes unchanged during engineering work.

## Next action

At submission, require [protected review and release checks](AGENTS.md#release-and-stop-conditions).
Inspect the PR and its check runs for the current state. Do not merge
without explicit release authority. After an authorised merge, verify
the accepted tree, both live reports, issue #14, public bytes and
branch protections. Use a protected revert PR if needed.

Continue [weekly monitoring](README.md#understanding-live-checks).
Unsigned data, partial route visibility and non-atomic issue updates
remain [known limitations](docs/adr/0024-issue-recovery.md).
