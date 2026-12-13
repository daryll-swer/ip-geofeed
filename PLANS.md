# Geofeed package redesign

## Current task

Start at `1db0014` (96 passing tests). The approved rollout has two protected
PRs. Keep the publication bytes, policy, workflow permissions, operational
outcomes and branch protections unchanged.

1. Implemented: advisory historical comparison, bounded Git reads and
   ten CLI regression tests. Locally, all 106 tests passed with warnings as
   errors, as did nine-prefix validation, Ruff lint and format, mypy,
   actionlint and whitespace checks. Hosted verification pending.
2. Pending: replace flat scripts with a source package and strict launcher,
   migrate the tests and workflows together, review and verify production.

The redesign retires the old commands at cutover. Keep them operational
until then. No public issue exercise, dependency expansion or live fault
injection. Next: check required validation and the accepted main revision
including publication and issue reconciliation before the cutover.

The following records describe the preceding release.

Use [AGENTS.md](AGENTS.md) for operating instructions, [ADR 0002](docs/adr/0002-independent-validation-and-publication.md) for validation boundaries and [ADR 0003](docs/adr/0003-issue-reconciliation.md) for reporting and recovery.

## Verified production checkpoint

- The [scheduled incident](https://github.com/daryll-swer/ip-geofeed/actions/runs/49035584344) affected reporting, not the audit or published data. The old error did not identify the GitHub request or HTTP status. Rate limiting remains a hypothesis.
- [PR #4](https://github.com/daryll-swer/ip-geofeed/pull/4) deployed authenticated publisher reads, bounded retries, currency checks and single-attempt writes at `336ef4a`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49039347766) passed 67 tests and nine prefixes. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49039347773) passed discovery, selected feeds, RPKI for seven observed prefixes, exact publication and healthy issue reconciliation.
- The [temporary exercise](https://github.com/daryll-swer/ip-geofeed/actions/runs/49039475039) created [test issue #5](https://github.com/daryll-swer/ip-geofeed/issues/5), then correctly stopped when the immediate list did not confirm its identity. A later read found it. Delayed visibility is plausible, not proven.
- Recovery used the same reconciliation logic with owner-authenticated GitHub CLI restricted to that existing issue. The identical report caused no write. Update, close, reopen and final closure were verified on #5. One closed test record remains. This was not a successful end-to-end workflow run. Do not repeat the exercise or recreate the temporary writer.

## Modernisation

- Keep the required `validate` job, reviewed CPython pin and isolated quality tools. Check release drift separately. Keep issue credentials out of discovery and PR scripts.
- Remove the temporary workflow and harness. Test delayed visibility and ambiguous writes with synthetic responses, never by injecting a live fault.
- Preserve the CRLF publication: 425 bytes, 11 CRLF records, SHA-256 `2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`.

## Verification and next action

Local implementation and independent review completed on 2026-12-13. The
integrated tree passed 96 offline tests with warnings as errors, nine-prefix
validation, Ruff lint and formatting, mypy on 14 source files, actionlint
and the diff checks. A clean macOS arm64 bootstrap and Python.org stable
release check passed. A fresh reader located the operating instructions,
trust boundaries and recovery actions from the repository alone.

For deployment evidence, match the accepted `main` SHA to the following
GitHub runs. PR checks alone cannot verify the trusted publisher.

1. [Validate geofeed](https://github.com/daryll-swer/ip-geofeed/actions/workflows/validate.yml?query=branch%3Amain+event%3Apush): check the required job including Linux setup and all offline checks.
2. [Live geofeed checks](https://github.com/daryll-swer/ip-geofeed/actions/workflows/live-audit.yml?query=branch%3Amain+event%3Apush): inspect both reports, issue reconciliation and published bytes. Confirm the temporary workflow is absent from the accepted tree.
3. [Python maintenance](https://github.com/daryll-swer/ip-geofeed/actions/workflows/python-maintenance.yml): inspect the job summary, including warnings on a successful run.

If these checks agree, no further rollout action is needed. Otherwise
investigate the failing stage using the [troubleshooting sequence](AGENTS.md#troubleshooting-and-scope).
Do not rerun the historical test.

## Remaining limitations

The geofeed is unsigned. WHOIS discovery can rely on plaintext URL binding. BGP visibility is observational and location accuracy is operator-reviewed. Issue updates are not atomic with run or issue selection. GitHub scheduling, API availability and personal notification delivery cannot be guaranteed. A delayed read must never justify resending an uncertain write.
