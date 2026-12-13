# Geofeed maintenance state

Read [AGENTS.md](AGENTS.md), [architecture](ARCHITECTURE.md) and the applicable ADR before editing. Recheck the actual checkout, protection and current workflow results; recorded observations are not live health.

## PR verification: evidence v2 and workflow contracts

Based on merged PR #12 (`3189419`). Commit, feature branch push, PR and
CI verification authorised; merge and deployment are not. Baseline: 290 test IDs. In v1 a warning
could conceal missing authority, feeds or publication without closing
an issue. All three counterexamples reproduced before migration.

- [Evidence v2](docs/adr/0009-execution-evidence.md): both operations,
  adapter and publisher now use v2 only. Independent tests cover omitted
  finalisation, partial work, justified skips and mixed-version recovery.
  Architecture and security follow-up confirmed the finalisation, deadline,
  supersession, unknown scope, mismatch, currency and symlink corrections.
  A fresh reader recovered the decisions, constraints and approval gates.
- [Workflow contracts](docs/adr/0010-workflow-contracts.md): independent
  offline change to development dependencies and tests, not production YAML.
  Fresh macOS arm64 bootstrap passed; Linux not verified here.
- Combined working tree: validation, comparison with HEAD, whitespace
  checks and `./geofeed check` passed. All 290 baseline IDs retained,
  315 tests passed. Statement lines 2,696/3,053 (88.3%); informational
  bytecode arms 2,226/3,586 (62.1%). Ruff lint and format, strict mypy
  (74 files), actionlint and limited pattern scan passed. The CSV, policy
  and three workflow files matched baseline bytes.
- Additional offline checks: 150 audit and 288 publication simulations;
  15 report/recovery and 11 workflow guard removals caught in memory.
  All 18 workflow tests passed with reformatted and reordered workflow
  inputs. These are not hosted results or proof of remote evidence.
- Tested snapshot (not a Git commit): SHA-256
  `d2789f9b0f81be1d8356ff53c7601696f7e4c91f61e9828b16ff21b7dfffd90c`.
  Hash the concatenation of each sorted repository-relative path, NUL
  and binary SHA-256 of its bytes for the 100 tracked and non-ignored
  untracked files excluding this changing status record.

**Review order:** first review report code, adapter, fixtures, non-workflow
tests and ADRs 0008/0009. Separately review the development pin, workflow
tests and parser with ADRs 0005/0010. The four root documents and ADR
inventory test integrate both changes. No production YAML edits.

**Next:** hosted checks pending at commit time. See the
[feature PR](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Afix%2Fgeofeed-report-v2-and-workflow-contracts)
for results tied to the exact head. Require Linux bootstrap and validation,
review the live audit and confirm the trusted publisher was skipped.
Stop for explicit merge approval. Production verification is separate;
follow the [deployment gates](#deployment-gates).

## Previous verification record (superseded by PR #12)

The 280-test candidate [`9d8223b`](https://github.com/daryll-swer/ip-geofeed/commit/9d8223bd9399af71ededa3ba4403b6b5ef777cf3)
was committed and pushed. The remote feature ref matched the full local
commit ID; `main` remained at `d423998`. That push did not request a PR.

All four [review findings](docs/reviews/2026-12-13-hardening.md)
are addressed. The [verification rules](docs/adr/0005-strict-verification.md#verification-failure-modes)
cover command order and execution, coverage failures, per-suite execution,
fixture exits, the audit hook and site-free launcher. No production package,
workflow, dependency, policy or geofeed changes relative to `9d8223b`.

- All 280 baseline IDs retained. The full check passed 290 tests, Ruff lint
  and formatting, strict mypy, actionlint and the limited pattern scan.
  In-process source coverage is unchanged; it does not measure the runner.
- Separate in-memory checks rejected all 13 altered workflows (previously
  two) and all 24 ordered mixed-suite skip cases (previously none). Three
  compile failures returned 1 and attempted each later gate once.
- Independent review exposed a pin-drift test failing for the wrong reason.
  The corrected test fails when only the pin consistency guard is removed.
  Coverage errors omit source; Ruff and test tracebacks may still show it.
- The three extra mypy restrictions passed across 72 files. Expression-level
  checks remain diagnostic, not a CI gate. No typing policy change.

[PR #12](https://github.com/daryll-swer/ip-geofeed/pull/12) merged at
`3189419`. Its [validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49086001383)
and [live checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49086001364)
are historical evidence for v1 only.

### Earlier branch checkpoint

Branch `fix/geofeed-evidence-and-reconciliation` starts at `d423998` (264 tests).
The four fixes cover missing RPKI evidence on observed routes, malformed
RDAP relationships, CRLF issue bodies and deadline crossings during polling.
The CLI, v1 report shape and CSV bytes are unchanged. Local validation and
comparison passed. In-memory substitution of the original producer, consumer,
RDAP, issue and polling behaviour broke the corresponding new regression tests.

Independent review found malformed relation text, loss of the specific
missing-RPKI finding at the report cap and a contradictory marker alongside
route results. All three now have regression tests. A fresh reader recovered
the purpose, controls, troubleshooting and approval boundaries from the docs.

Offline checks: all 264 baseline test IDs retained, 16 added, 280 passed.
Statement lines: 2,377/2,713 (87.6%); informational bytecode arms:
1,741/2,890 (60.2%). Ruff lint and formatting, strict mypy (72 files),
actionlint, the limited pattern scan and diff whitespace checks passed.
The CSV matched the baseline hash below. A separate 36-case offline matrix
checked the producer, workflow adapter and issue recovery together.

## Baseline and rollout

- Baseline `1db0014`: 96 passing tests. Preserve 425 bytes, 11 CRLF lines, nine prefixes and SHA-256 `2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16` for this migration. This is not a ban on approved geofeed updates.
- [PR #7](https://github.com/daryll-swer/ip-geofeed/pull/7) merged at `ed28bef`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211213) passed 106 tests. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211191) passed APNIC discovery, selected feeds, RPKI for seven observed prefixes, exact publication and issue reconciliation without mutation. Both public URLs matched the baseline bytes.
- [PR #8](https://github.com/daryll-swer/ip-geofeed/pull/8) completed the package migration at `4e89450`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044976914) passed 163 tests (84.9% in-process statement-line coverage), Ruff, strict mypy, actionlint and the limited pattern scan. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044976908) passed for seven observed routes and both publications matched; the publisher made no change. [Maintenance](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044986695) verified the pin at that time.

## Engineering hardening

1. [PR #9](https://github.com/daryll-swer/ip-geofeed/pull/9) merged at `cf815a6`: stdout-only audit and publication, bounded findings, explicit evidence errors and validated recovery. See [ADR 0008](docs/adr/0008-live-reports.md). [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49074894897) passed 215 tests (86.3% in-process statement-line coverage). [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49074894763) passed APNIC, selected feeds, RPKI for seven observed routes, exact publication and issue reconciliation without mutation. Both public endpoints matched the baseline.
2. [PR #10](https://github.com/daryll-swer/ip-geofeed/pull/10) merged at `a453454`: corroborate RIPEstat statuses, preserve both mixed invalidity reasons, reject malformed numeric types and block IRR-only fallback on conflicting lease evidence. See [ADR 0002](docs/adr/0002-independent-validation-and-publication.md#clarification-corroborating-route-evidence). [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49079329095) passed 232 tests (87.3% in-process statement-line coverage). [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49079329142) passed both reports, including seven observed routes. The publisher made no change and both public endpoints matched the baseline.
3. [PR #11](https://github.com/daryll-swer/ip-geofeed/pull/11) merged at `d423998`: isolated test discovery, fixture-exit checks, informational branch measurement and import contracts. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49080773253) passed 264 tests, 87.4% statement lines and 60.3% bytecode arms. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49080773260) passed for seven observed routes and exact publication, with no issue change. See [ADR 0005](docs/adr/0005-strict-verification.md) and [ADR 0006](docs/adr/0006-http-boundary.md).

## Deployment gates

Confirm user authorisation for branch push, PR submission and external checks before performing them. These are separate from production approval. Stop before **each** merge for explicit user approval of the reviewed revision. Recheck branch protection, candidate identity, required validation, read-only live audit and skipped PR writer. Do not stack changes on an unverified release.

After each approved merge, verify the accepted main SHA, [validation](https://github.com/daryll-swer/ip-geofeed/actions/workflows/validate.yml), both [live reports and publisher](https://github.com/daryll-swer/ip-geofeed/actions/workflows/live-audit.yml), APNIC, observed routes, RPKI and exact bytes at both public URLs. Record outcomes on the PR; stop on discrepancies. Verify the [maintenance summary](https://github.com/daryll-swer/ip-geofeed/actions/workflows/python-maintenance.yml) separately when affected.

## Operational limits

- Registry discovery remains unsigned. The operator owns geographic accuracy. Route evidence is limited to observed paths. External availability, cache convergence and final issue-write races cannot be guaranteed.
- The [earlier publisher incident](https://github.com/daryll-swer/ip-geofeed/actions/runs/49035584344) lacked a recorded HTTP status; throttling was never proven. [PR #4](https://github.com/daryll-swer/ip-geofeed/pull/4) added bounded authenticated reconciliation. The temporary exercise stopped on immediate read-back; later reconciliation completed the lifecycle on [closed test issue #5](https://github.com/daryll-swer/ip-geofeed/issues/5). Do not reopen it or restore the temporary workflow. Use offline simulations.
- [ADR 0003](docs/adr/0003-issue-reconciliation.md) governs ambiguous writes. Do not weaken checks, change policy, edit network state or bypass protection to make a job pass. Recover through a reviewed revert PR.
