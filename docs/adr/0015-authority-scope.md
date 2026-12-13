# ADR 0015: Independent authority scope and recovery eligibility

Date: 2026-12-13

Status: Accepted. [ADR 0018](0018-policy-obligations.md) supersedes
count-only receiver validation. Extends [ADR 0012](0012-evidence-integrity.md) without
changing the v3 wire format. Supersedes reliance on internally consistent
authority totals alone for [recovery](0009-execution-evidence.md#trust-boundary).
[ADR 0021](0021-execution-receipts.md) adds mandatory v4 receipts to
the trusted identity checks.

## Context

A discovery plan can omit a prefix and still evaluate everything it
planned. Two reports can even agree on the same wrong scope. In an offline
experiment with nine required prefixes, shortening either or both plans
to one allowed a simulated issue closure. This demonstrated a missing
check, not an observed production omission.

## Decision

The obligation comes from the input, not the lookup loop. Take the distinct
union of canonical feed prefixes and explicit policy delegations before
registry work. An exact match contributes once, but a parent and child
remain separate. Sharing a lookup does not override delegation rules.
Refuse more than 1,024 distinct prefixes before registry queries.

For a complete authority result the required, planned, attempted and
conclusively evaluated identities must agree. An unexpected identity
cannot make up for an omission. Rediscovery replaces execution and
selection evidence, not the input obligation. Keep invalid input, lost
currency and other justified exceptions in the [decision table](0009-execution-evidence.md#decision-table).

The CI adapter and issue publisher each derive the required number from
the event commit's CSV and policy, independently of discovery and of the
other job. Use bounded local Git reads without ambient credentials. Share
CSV syntax and prefix canonicalisation, not the planner. The publisher
must work without site packages and does not revalidate geography, perform
registry lookups or fetch discovered URLs.

Before closure, both reports must pass for the current revision, run and
attempt, and each must account for the independently established scope.
An unavailable scope, disagreement or invalid report cannot authorise
closure. Keep valid findings from the other report. Supersession prevents
mutation. Decide recovery from validated evidence before formatting the
issue; no wording or empty list of messages constitutes a pass.

## Consequences

The two modes share fixed prefix obligations, not a frozen view of
registrations, origins or URLs. Do not require dynamic observations to
match between calls. Local commands still evaluate their supplied inputs.
No new fields, credentials, workflow permissions or dependencies are needed.

The adapter checks working bytes before and after execution. This assumes
a trusted checkout: transient changes reversed between checks could go
unnoticed. Consult the live log for warning details when the adapter
withholds an uncorroborated report from the publisher.

V3 exposes counts, not the evaluated identity set. Receivers can detect
identical undercounts but cannot independently detect a fabricated
equal-sized substitution. Shared parser errors can affect both readers.
These checks do not attest that requests were made or that external
answers were correct. A digest alone would not prove that either.

Test the [contract](../evidence-contract.md) with independently constructed
wire examples, synthetic discovery faults and a mocked issue writer.
Keep a valid smaller input as a control: a fixed count for today's file
would be wrong. Change and revert both receivers and producers together
through protected pull requests.
