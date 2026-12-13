# Geofeed maintenance state

Read [AGENTS.md](AGENTS.md), [architecture](ARCHITECTURE.md) and the applicable ADR before editing. Recheck the actual checkout, protection and current workflow results; recorded observations are not live health.

## Baseline and rollout

- Baseline `1db0014`: 96 passing tests. Preserve 425 bytes, 11 CRLF lines, nine prefixes and SHA-256 `2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16` for this migration. This is not a ban on approved geofeed updates.
- [PR #7](https://github.com/daryll-swer/ip-geofeed/pull/7) merged at `ed28bef`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211213) passed 106 tests. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211191) passed APNIC discovery, selected feeds, RPKI for seven observed prefixes, exact publication and issue reconciliation without mutation. Both public URLs matched the baseline bytes.
- [PR #8](https://github.com/daryll-swer/ip-geofeed/pull/8) completed the package migration at `4e89450`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044976914) passed 163 tests (84.9% in-process statement-line coverage), Ruff, strict mypy, actionlint and the limited pattern scan. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044976908) passed for seven observed routes and both publications matched; the publisher made no change. [Maintenance](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044986695) verified the pin at that time.

## Engineering hardening

1. [PR #9](https://github.com/daryll-swer/ip-geofeed/pull/9) merged at `cf815a6`: stdout-only audit and publication, bounded findings, explicit evidence errors and validated recovery. See [ADR 0008](docs/adr/0008-live-reports.md). [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49074894897) passed 215 tests (86.3% in-process statement-line coverage). [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49074894763) passed APNIC, selected feeds, RPKI for seven observed routes, exact publication and issue reconciliation without mutation. Both public endpoints matched the baseline.
2. Implemented on `fix/corroborate-routing-evidence`: corroborate RIPEstat statuses, preserve both mixed invalidity reasons, reject malformed numeric types and block IRR-only fallback on conflicting lease evidence. See [ADR 0002](docs/adr/0002-independent-validation-and-publication.md#clarification-corroborating-route-evidence).
3. After the second verified deployment: compare standard discovery, coverage and other development tooling with existing safeguards. Adopt only proven improvements without new production dependencies. Reassess transport and complete the recovery review.

## Deployment checkpoint

The routing candidate starts at verified production revision `cf815a6`. Local validation and comparison passed for nine prefixes. All 232 tests passed (87.3% in-process statement-line coverage), including the [2,496-case routing matrix](tests/properties/test_routing.py) and [lease regressions](tests/unit/test_routing.py). Ruff, strict mypy, actionlint and the limited pattern scan passed. Additional offline checks covered 192 lease combinations and 25 report-to-issue cases. Eight targeted in-memory mutations were detected. Independent review identified a disappearing supporting payload; the fix passed the original dual-stack reproduction and re-review.

Hosted checks and production verification are pending at commit time. Find the [routing PR](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Afix%2Fcorroborate-routing-evidence) for current evidence. Next: confirm hosted validation, audit and skipped writer for the exact candidate, then obtain explicit approval before merging. Do not start tooling changes before production verification.

Confirm user authorisation for branch push, PR submission and external checks before performing them. These are separate from production approval. Stop before **each** merge for explicit user approval of the reviewed revision. Recheck branch protection, candidate identity, required validation, read-only live audit and skipped PR writer. Do not stack changes on an unverified release.

After each approved merge, verify the accepted main SHA, [validation](https://github.com/daryll-swer/ip-geofeed/actions/workflows/validate.yml), both [live reports and publisher](https://github.com/daryll-swer/ip-geofeed/actions/workflows/live-audit.yml), APNIC, observed routes, RPKI and exact bytes at both public URLs. Record outcomes on the PR; stop on discrepancies. Verify the [maintenance summary](https://github.com/daryll-swer/ip-geofeed/actions/workflows/python-maintenance.yml) separately when affected.

## Operational limits

- Registry discovery remains unsigned. The operator owns geographic accuracy. Route evidence is limited to observed paths. External availability, cache convergence and final issue-write races cannot be guaranteed.
- The [earlier publisher incident](https://github.com/daryll-swer/ip-geofeed/actions/runs/49035584344) lacked a recorded HTTP status; throttling was never proven. [PR #4](https://github.com/daryll-swer/ip-geofeed/pull/4) added bounded authenticated reconciliation. The temporary exercise stopped on immediate read-back; later reconciliation completed the lifecycle on [closed test issue #5](https://github.com/daryll-swer/ip-geofeed/issues/5). Do not reopen it or restore the temporary workflow. Use offline simulations.
- [ADR 0003](docs/adr/0003-issue-reconciliation.md) governs ambiguous writes. Do not weaken checks, change policy, edit network state or bypass protection to make a job pass. Recover through a reviewed revert PR.
