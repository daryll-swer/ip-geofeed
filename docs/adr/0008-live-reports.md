# ADR 0008: Bounded live reports and evidence-based recovery

Date: 2026-12-13

Status: Accepted. Extends [ADR 0002](0002-independent-validation-and-publication.md)
and [ADR 0003](0003-issue-reconciliation.md). Replaces report-file delivery,
not the version 1 report format or the [comparison policy](0007-independent-comparison.md).
[ADR 0009](0009-execution-evidence.md) supersedes the v1 stage model,
missing-work markers and recovery validation below. The stdout handoff,
budgets, limits, exit codes and prohibition on stale recovery still apply.
[ADR 0012](0012-evidence-integrity.md) replaces the observation fields below.
[ADR 0021](0021-execution-receipts.md) requires v4 receipts within the same limits.

## Decision

An output path could truncate a feed or policy, and a stale file could be
mistaken for the current process result. Remove `--json-report` instead of
trying to recognise every alias. Capture stdout and exit status from the
same invocation. The live commands write no report file. Shell redirection
is still a caller-side write: never point it at a protected input.

Each completed evaluation emits one compact ASCII JSON document and a
newline. Reserve stderr for diagnostics. The workflow adapter checks the
envelope, mode, revision, size, stage evidence and exit status before exporting each
report. An absent or rejected result must not be replaced with old data.
On trusted runs, attempt publication even if the audit fails. Keep both
outcomes visible. PRs never verify an unaccepted publication or write issues.

The audit and publication have internal budgets of 15 minutes and two
hours. The adapter bounds each child separately at 16 and 121 minutes
respectively, including stdout collection, within the 140-minute job.
Those margins allow normal startup and shutdown; they cannot guarantee
completion if runner setup is delayed or GitHub cancels the job.

| Exit | Interpretation |
| --- | --- |
| 0 | Pass or warning. Inspect the outcome before treating it as recovery. |
| 1 | Proven failure, such as an invalid policy or a readable accepted blob differing from the candidate. |
| 2 | Incomplete evidence, such as unavailable Git data, an unreadable policy or a resource limit. |
| 3 | Superseded revision. Do not reconcile stale findings. |

Usage, runtime and unexpected process errors can leave no report. The
absence of a report is not a successful evaluation. Historical comparison
remains advisory and is not an accepted-publication check.

An empty but readable accepted Git blob is evidence of a mismatch against
a valid candidate, not missing evidence. After discovery, convergence and
currency checks, a fully received unequal managed body proves a mismatch.
A limit on optional parsing of that body is a secondary warning; inability
to obtain the complete body is incomplete, not proof of different bytes.

## Limits and recovery

Limit each JSON line to 32,768 characters excluding its terminating newline
and each report to 100 findings across all its stages. Keep actionable evidence ahead of
informational detail. Preserve a confirmed failure per affected stage.
If actionable findings cannot fit, signal
`finding-limit` and mark the affected evaluation incomplete. Refreshing
registry evidence must not append a second unbounded batch of findings.

Treat job outputs as untrusted even on main. Validate the report structure,
identity, stage results and observations independently before rendering.
An audit claiming successful routing checks needs scope `ripe-ris-bgp-state`,
a valid `timestamp` and integer counts satisfying `collectors > 0` and
`matching_paths >= prefixes > 0`. Booleans are not counts. A well-formed
snapshot with zero matching paths and prefixes warns and leaves RPKI
unevaluated. Publication does not supply audit observations.

With observed routes, missing RPKI evaluation is incomplete (exit 2), even
alongside a formatting warning. Reserve `rpki-evidence-missing` for this
unprefixed audit finding. Retain it at the finding cap without displacing
the last proven failure from a stage. Derive it from the current snapshot
so a later completed evaluation does not inherit it. Reject incoming reports
with observed routes but unevaluated RPKI or an RPKI warning. The missing
evaluation marker cannot coexist with per-route RPKI findings. In contrast,
one invalid route and a lookup failure for another can legitimately coexist.
Neither an incomplete nor a rejected report can establish issue recovery.
This is a consistency check on aggregate evidence, not an independent
revalidation of each route by the privileged job.

Only two current, complete passes allow issue closure. A retained failure
still blocks closure when overflow makes the outcome incomplete. Contradictory,
missing or malformed evidence cannot establish recovery. Supersession
prevents mutation. Report validation checks internal consistency; it does
not authenticate external evidence or remove the final GitHub write race.

Only the authority findings `geofeed-signature-not-verified`,
`plaintext-whois-url-binding` and `lease-supported-by-apnic-irr` are
informational. Change the producer and validator together before adding
another code in that category. Never discard a failure simply because its
severity was relabelled.

## Verification and rollback

Use deterministic clocks, fake child processes and offline report
round-trips. See the [report limits](../../tests/unit/test_reports.py),
[handoff](../../tests/integration/test_live_report_handoff.py) and
[recovery](../../tests/unit/test_issue_reconciliation.py) tests.
Exercise rejected output, incomplete stages, mixed outcomes,
rediscovery, count and size boundaries and malformed recovery claims.
Review workflow permissions and verify both reports on the accepted SHA.
Roll back producer, workflow and consumer together via a protected PR;
do not restore a single old caller or reuse a saved report.
