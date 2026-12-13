# Geofeed maintenance state

Read [AGENTS.md](AGENTS.md), [architecture](ARCHITECTURE.md) and the applicable ADR before editing. Recheck the actual checkout, protection and current workflow results; recorded observations are not live health.

## Baseline and rollout

- Baseline `1db0014`: 96 passing tests. Preserve 425 bytes, 11 CRLF lines, nine prefixes and SHA-256 `2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16` for this migration. This is not a ban on approved geofeed updates.
- [PR #7](https://github.com/daryll-swer/ip-geofeed/pull/7) merged at `ed28bef`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211213) passed 106 tests. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211191) passed APNIC discovery, selected feeds, RPKI for seven observed prefixes, exact publication and issue reconciliation without mutation. Both public URLs matched the baseline bytes.
- [PR #8](https://github.com/daryll-swer/ip-geofeed/pull/8) completed the package migration at `4e89450`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044976914) passed 163 tests (84.9% in-process statement-line coverage), Ruff, strict mypy, actionlint and the limited pattern scan. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044976908) passed for seven observed routes and both publications matched; the publisher made no change. [Maintenance](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044986695) verified the pin at that time.

## Engineering hardening

1. Implemented on `fix/bounded-live-reports` from `4e89450`: stdout-only audit and publication, bounded findings, explicit evidence errors and validated recovery. See [ADR 0008](docs/adr/0008-live-reports.md).
2. After approved deployment and verification of the first change: corroborate RPKI states and mixed invalidity reasons, reject malformed types, strengthen typed domain boundaries and add independent property tests.
3. After the second verified deployment: compare standard discovery, coverage and other development tooling with existing safeguards. Adopt only proven improvements without new production dependencies. Reassess transport and complete the recovery review.

## Deployment checkpoint

The first hardening change is a candidate, not a production result. Local checks passed for nine prefixes and 215 tests (86.3% in-process statement-line coverage), Ruff, strict mypy, actionlint and the limited secret scan. Independent reviews covered the code, security boundaries and fresh-agent recovery. Regression cases include child deadlines, report overflow, false recovery, UTC conversion, unavailable Git evidence and confirmed byte mismatches. Five in-memory mutations were detected (severity, issue closure, publication equality, deadlines and RPKI maximum length).

Hosted checks and production verification are pending at commit time. For current evidence, locate the [report hardening PR](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Afix%2Fbounded-live-reports), check its exact head and compare it with the reviewed checkout. Next: verify the required PR job, audit and skipped writer, then obtain user approval before merging. Do not proceed to routing changes until the accepted revision has been verified.

Confirm user authorisation for branch push, PR submission and external checks before performing them. These are separate from production approval. Stop before **each** merge for explicit user approval of the reviewed revision. Recheck branch protection, candidate identity, required validation, read-only live audit and skipped PR writer. Do not stack changes on an unverified release.

After each approved merge, verify the accepted main SHA, [validation](https://github.com/daryll-swer/ip-geofeed/actions/workflows/validate.yml), both [live reports and publisher](https://github.com/daryll-swer/ip-geofeed/actions/workflows/live-audit.yml), APNIC, observed routes, RPKI and exact bytes at both public URLs. Record outcomes on the PR; stop on discrepancies. Verify the [maintenance summary](https://github.com/daryll-swer/ip-geofeed/actions/workflows/python-maintenance.yml) separately when affected.

## Operational limits

- Registry discovery remains unsigned. The operator owns geographic accuracy. Route evidence is limited to observed paths. External availability, cache convergence and final issue-write races cannot be guaranteed.
- The [earlier publisher incident](https://github.com/daryll-swer/ip-geofeed/actions/runs/49035584344) lacked a recorded HTTP status; throttling was never proven. [PR #4](https://github.com/daryll-swer/ip-geofeed/pull/4) added bounded authenticated reconciliation. The temporary exercise stopped on immediate read-back; later reconciliation completed the lifecycle on [closed test issue #5](https://github.com/daryll-swer/ip-geofeed/issues/5). Do not reopen it or restore the temporary workflow. Use offline simulations.
- [ADR 0003](docs/adr/0003-issue-reconciliation.md) governs ambiguous writes. Do not weaken checks, change policy, edit network state or bypass protection to make a job pass. Recover through a reviewed revert PR.
