# Geofeed maintenance state

Read [AGENTS.md](AGENTS.md), [architecture](ARCHITECTURE.md) and the applicable ADR before editing. Recheck the actual checkout, protection and current workflow results; recorded observations are not live health.

## Baseline and rollout

- Baseline `1db0014`: 96 passing tests. Preserve 425 bytes, 11 CRLF lines, nine prefixes and SHA-256 `2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16` for this migration. This is not a ban on approved geofeed updates.
- [PR #7](https://github.com/daryll-swer/ip-geofeed/pull/7) merged at `ed28bef`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211213) passed 106 tests. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211191) passed APNIC discovery, selected feeds, RPKI for seven observed prefixes, exact publication and issue reconciliation without mutation. Both public URLs matched the baseline bytes.
- Package migration from `ed28bef` on `refactor/strict-geofeed-package`: integrated the launcher, source package, tests, tooling, workflows and handover. Independent review identified an early test-package import. It now runs inside the offline guard with a regression test. Fresh-agent review clarified recovery, staged changes and setup side effects.
- Local evidence: nine prefixes validated and compared; the working checkout and a matching Git tree with a fresh macOS bootstrap passed 163 tests, Ruff lint and format, strict mypy, actionlint and a limited secret scan. In-process statement-line coverage was 84.9%. See [ADR 0005](docs/adr/0005-strict-verification.md) for limits.

## Deployment checkpoint

Hosted evidence belongs on the [package migration PR](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Arefactor%2Fstrict-geofeed-package). These checks are pending at the time of committing this record. Inspect the PR and the exact accepted SHA before repeating any action. This document grants no authority to push, merge, run external checks or activate workflows.

1. With rollout approval, submit the reviewed candidate. Verify the protected GitHub Actions `validate` job, PR audit, skipped issue writer and unchanged main base before a normal protected merge.
2. Match the accepted main SHA to [validation](https://github.com/daryll-swer/ip-geofeed/actions/workflows/validate.yml) and [trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/workflows/live-audit.yml). Inspect both JSON reports, APNIC, observed routes, RPKI, exact bytes at both endpoints and the separate publisher outcome.
3. Verify the [Python maintenance](https://github.com/daryll-swer/ip-geofeed/actions/workflows/python-maintenance.yml) summary separately. Record the results on the PR. If complete, no rollout action remains; investigate any discrepancy before retrying.

## Operational limits

- Registry discovery remains unsigned. The operator owns geographic accuracy. Route evidence is limited to observed paths. External availability, cache convergence and final issue-write races cannot be guaranteed.
- The [earlier publisher incident](https://github.com/daryll-swer/ip-geofeed/actions/runs/49035584344) lacked a recorded HTTP status; throttling was never proven. [PR #4](https://github.com/daryll-swer/ip-geofeed/pull/4) added bounded authenticated reconciliation. The temporary exercise stopped on immediate read-back; later reconciliation completed the lifecycle on [closed test issue #5](https://github.com/daryll-swer/ip-geofeed/issues/5). Do not reopen it or restore the temporary workflow. Use offline simulations.
- [ADR 0003](docs/adr/0003-issue-reconciliation.md) governs ambiguous writes. Do not weaken checks, change policy, edit network state or bypass protection to make a job pass. Recover through a reviewed revert PR.
