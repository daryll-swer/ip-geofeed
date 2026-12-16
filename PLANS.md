# AS149794 maintenance checkpoint

## Last verified production baseline

[PR #45](https://github.com/daryll-swer/ip-geofeed/pull/45) completed the
Balanced migration on 16 December 2026 at
`1d2f5db6dedda1dc94d8c19a3c467585255fb36a`.
[PR validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49758364204)
tested the accepted tree `e22f5b6f180bf25a9911fabbde9dcfe382458346`.
[Production validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49758562541)
passed the Linux bootstrap, comparison, 262 tests and quality checks.
[Live monitoring](https://github.com/daryll-swer/ip-geofeed/actions/runs/49758562570)
returned two complete passes on attempt 1: nine APNIC prefixes, one
managed feed and seven valid observed origins. Both URLs served the
accepted bytes. The writer reported `issue-unchanged`; #14 stayed closed.
These are observations of that revision, not fixed future counts.

The protected data baseline for this engineering change is 425 bytes,
11 CRLF lines, nine rows and SHA-256
`2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`.
No data, network policy, workflow, permissions or dependency change.

## Targeted hardening

- Complete locally: make repeated informational notices harmless at the
  reporting limit, preserve actionable categories, distinguish registry
  limits from outages, and share existing work bounds. No format change.
- Replaced the live command test's assumption of nine rows. The protected
  geography checks still read the actual CSV. Updated the operator guide,
  [agent instructions](AGENTS.md), [architecture](ARCHITECTURE.md)
  and both linked decisions.
- Local verification: validation and comparison with the baseline passed.
  All 275 offline tests passed (238 unit, 17 property, 20 acceptance),
  alongside Ruff, strict mypy, actionlint and the limited pattern scan.
  Both simulated jobs handled 1,024 distinct prefixes and one shared URL.
  Under the reporting cap, 96 comparison cases had byte-identical output;
  48 overflow cases preserved the intended outcomes. The old row-count
  test failed on an added or removed row; both changes, a location edit
  and unchanged input passed the corrected checks in memory.
- Protected design and implementation reviews covered diagnostic retention,
  authority bounds and recovery. The implementation review found no
  material Python defect. Its documentation finding was addressed by
  pinning the download comparison to the exact confirmed Git commit.
  The runbook also names the full trusted workflow for notification recovery.

## Release and next action

The results above are pre-release evidence. Hosted validation and
production checks are recorded separately on the
[hardening PR](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Afix%2Fbounded-diagnostics)
and in [Actions](https://github.com/daryll-swer/ip-geofeed/actions).
Check the actual remote SHA before resuming; do not repeat a completed
release.

Before merge, require a reviewed tree and matching protected CI. After
merge, verify [the accepted publication](README.md#5-verify-the-merged-change),
both main workflows, results, issue action and protections. If already
verified, the next action is [weekly monitoring](README.md#validation-and-monitoring).
No further migration or general audit cycle is planned.

Known limits: unsigned data and partial route visibility remain. A
concurrent main update during an issue write is detectable, not atomic.
See [recovery](docs/adr/0024-issue-recovery.md) before intervening.
