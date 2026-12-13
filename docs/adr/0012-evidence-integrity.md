# ADR 0012: Evidence integrity and report v3

Date: 2026-12-13

Status: Accepted. Supersedes the wire version and observation format of
[ADR 0009](0009-execution-evidence.md) and [ADR 0008](0008-live-reports.md).
Retains the stage decision table and [revision isolation](0011-publication-currency.md).
[ADR 0015](0015-authority-scope.md) supersedes aggregate-only authority
validation for recovery. [ADR 0021](0021-execution-receipts.md) replaces
the v3 envelope with v4; observation timing and run binding still apply.

## Context

V2 recorded distinct work and finalisation, but a completed stage could
contain impossible counts. Changing one count or replacing the timestamp
with an old, parseable value still allowed a mock issue closure. V2 lacked
the total snapshot size and time of evaluation. Rechecking age against
publisher time would incorrectly count up to two hours of convergence.

## Decision

Use the [evidence contract](../evidence-contract.md) for both commands.
Keep raw input validation and independent receiver checks. Use UTC for
evidence and monotonic budgets for elapsed work. Compare snapshot time to
evaluation time. Corroborate the latter against the audit invocation and
the current [workflow run](https://docs.github.com/en/rest/actions/workflow-runs#get-a-workflow-run)
attempt. Do not grant issue-write permission to the audit or repeat the
network audit in the publisher.

The full observation layout changes as follows (illustrative values):

```json
{"scope":"ripe-ris-bgp-state","timestamp":"2026-12-13T08:00:00+00:00","collectors":2,"matching_paths":3,"prefixes":2}
```

```json
{"scope":"ripe-ris-bgp-state","snapshot_at":"2026-12-13T08:00:00Z","evaluated_at":"2026-12-13T09:00:00Z","snapshot_rows":4,"collectors":2,"matching_paths":3,"prefixes":2}
```

Change the envelope's integer `version` from 2 to 3 for audit **and**
publication. Publication observations remain `{}`. Do not infer missing
evidence from a v2 document or permit a mixed-version recovery.

Previously neither forwarded output identified a run. Both now have an
adapter-only `run` member, for example `{"id":123,"attempt":2}`. Never
accept this member from a child. A commit can be run repeatedly, so the
SHA and a valid audit time alone cannot establish that the publication
result came from this attempt. Reject conflicting workflow clocks beyond
the [documented tolerance](../evidence-contract.md#routing-snapshot).

## Consequences

Deploy and revert the producer, adapter, publisher and fixtures together
through protected PRs. Use a full current run for recovery; never replay
old outputs. This contract checks consistency, not cryptographic provenance.
Keep independent negative controls for both individual and correlated
changes. Add new fields to the matrix before relying on them for recovery.
