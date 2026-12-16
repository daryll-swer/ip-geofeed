# AS149794 maintenance checkpoint

## Local CSV repair

Implemented on top of [PR #46](https://github.com/daryll-swer/ip-geofeed/pull/46).
Only bare `./geofeed validate` in the checkout root outside CI may
normalise the managed CSV. It repairs one leading UTF-8 BOM, LF or mixed
separators and a missing final CRLF. It does not infer text encoding or
change location fields. [CI](.github/workflows/validate.yml) uses
`./geofeed validate --check` and must reject unrepaired bytes.

- Reproduced the old behaviour with disposable files: LF and BOM were
  rejected without repair; a missing terminator was accepted.
- Candidate: 285 offline tests passed (243 unit, 17 property, 25
  acceptance), plus Ruff, strict mypy, actionlint and the limited scan.
  Read-only validation and comparison with the accepted base passed.
  The real launcher ran on disposable candidate files, including
  mixed endings, invalid input, repeated validation and read-only CI.
- Protected design and final review completed. The targeted recheck
  confirmed external input compatibility, CI marker isolation and
  read-only troubleshooting guidance. The 17 CLI tests also passed
  locally with both CI markers inherited by the test process.
- No change to published data, authority, routes, issue recovery,
  permissions or dependencies. Use one editor at a time. Replacement
  checks the source again, but a save racing the final rename cannot be
  ruled out. See [local file repairs](ARCHITECTURE.md#local-file-repairs).

At submission: local verification is complete. Hosted CI, tested-tree
agreement and post-merge verification are pending. See the protected PR
and its linked runs for release evidence. Follow the
[release checks](AGENTS.md#release-and-stop-conditions) before treating
this as deployed.

## Last verified production baseline

[PR #46](https://github.com/daryll-swer/ip-geofeed/pull/46) merged as
`8e9077d430a524909be823c9d1554ceaf3713074`. The
[protected PR check](https://github.com/daryll-swer/ip-geofeed/actions/runs/49766870212)
tested the accepted tree `3435e9e951b2c899d2a665a5d31fca97feb5bb86`.
[Production validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49767111430)
passed 275 tests. [Live checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49767111353)
passed on attempt 1: nine APNIC prefixes, one managed feed and seven
valid observed origins. The writer reported `issue-unchanged`; #14
remained closed. These are observations, not future count requirements.

Both URLs served 425 bytes, 11 CRLF lines and nine rows with SHA-256
`2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`.
Keep these bytes unchanged during engineering work.

[PR #45](https://github.com/daryll-swer/ip-geofeed/pull/45) completed
the Balanced migration. No further migration or general audit is pending.
Continue [weekly monitoring](README.md#validation-and-monitoring).
Unsigned data, partial route visibility and the non-atomic issue update
remain [known limitations](docs/adr/0024-issue-recovery.md).
