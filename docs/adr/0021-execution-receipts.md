# ADR 0021: Schema v4 execution receipts and recovery verification

Date: 2026-12-13

Status: Accepted. Replaces the wire version in [ADR 0012](0012-evidence-integrity.md)
and the use of aggregate feasibility alone in [ADR 0018](0018-policy-obligations.md).
Keep the Git-derived scope, observation windows and [stage prerequisites](0009-execution-evidence.md#decision-table).

## Context

Two reports can agree on an impossible result. With no independent
delegations, two selected URLs cannot include just one managed URL.
Even a feasible total does not say which prefix or partition was
evaluated. Counting attempts is not evidence that the obligations and
the completed work coincide.

## Decision

Use the [v4 contract](../evidence-contract.md). Keep plans, attempts,
conclusive evaluations and explicit finalisation separate from diagnostic
severity. Bind private work to its actual identities. Replace dependent
evidence on rediscovery; never combine two generations to get a pass.

Keep the execution record compact, not the trust decision. The adapter
and publisher each read the accepted CSV and policy from Git. Rebuild
the canonical union and policy boundaries before trusting the supplied
dispositions, selected groups or counts. A managed aggregate can contain
multiple independent delegations and intervening managed ranges. A
single label on the aggregate cannot describe this.

Do not include URL values or URL hashes in a public receipt. Number
groups locally and retain their relationship to the policy partitions.
For public origin prefixes compare separate commitments to the observed
and actually evaluated identity sets. Use the existing trusted channel
for revision checks, not a child-supplied assertion of run identity.

### Clarification: scope and identity

Collect work under one fixed mode and revision. A revision check
at the receiver cannot detect a collector that has relabelled its
own prior work with the expected revision.

Identity alone is insufficient. Copying completed work into another
draft can leave the recipient's identity unchanged. Bind the original
execution evidence at snapshot time and compare by value before
projection. Equal copies are legitimate. Changed work cannot authorise
recovery. This is a local consistency check, not authentication.

Do not use a count to decide whether to test a known route set
against the very digest being used to corroborate that count.
Check the [bounded named sets](../evidence-contract.md#route-diagnostic-consistency)
against both commitments. Keep a positive match distinct from an
unknown set. This neither inverts a digest nor authenticates a query.

### Clarification: route attempts

The two commitments omit attempted but unevaluated identities.
An interrupted attempt on a substituted route could therefore look
identical to one on the required route. Corroborate the plan and
attempts while the producer still has those identities. On a
mismatch withhold receipts, but retain independently supported work
and findings. This does not change what a v4 receiver can prove.
See [route diagnostic consistency](../evidence-contract.md#route-diagnostic-consistency).

Corroboration alone cannot distinguish two consistent partial reports
that credit different attempted routes. Keep the original immutable
route projection in the draft, after collection limits and before
wire fitting. This checks accidental replacement within the producer
without duplicating the route ledger or publishing attempt identities.
Do not use the binding as evidence of external authenticity.

### Clarification: terminal claims

Individual eligibility is necessary but not sufficient. Two claims
can each fit one failed group yet be mutually exclusive for that
group. Corroborate [terminal outcomes](../evidence-contract.md#terminal-diagnostic-compatibility)
together, separating exclusive exits from accompanying diagnostics.
Registry cells, selected URL groups and final publication fetches
are different units of work. Do not treat a shared URL as evidence
of several independent fetches.

Allocate bounded attribution work across disconnected groups before
searching. This preserves the global limit while preventing an early
ambiguity from exhausting the budget for an unrelated operation.

### Clarification: diagnostic provenance

An unconstrained severity or subject can change the meaning of
otherwise consistent receipts. For example, assigning the unsigned
discovery notice to a specific prefix does not become valid just
because that prefix exists. Supersede generic validation of known
diagnostics with [operation-specific rules](../evidence-contract.md#recognised-diagnostics).
Preserve the open v4 vocabulary for extensions under its existing
constraints. Do not require optional informational notices to survive
compaction. A recognised code cannot be used to assert an outcome
that its operation cannot produce.

Address capacity alone cannot justify a second result from one
cached covering-lease lookup. Distinguish mutually exclusive outcomes
from separate subranges, using the [operation identities](../evidence-contract.md#one-operation-one-interruption).
This qualifies retained diagnostics; it adds no network checks.

### Clarification: one assessment per receiver

Previously the publisher checked a report, then recomputed the
support for individual findings while formatting an issue. A change
to one path could put the message at odds with the decision. Replace
that second calculation with a [single assessment](../evidence-contract.md#receiver-assessment)
of each report against this receiver's inputs. Keep simultaneous
problems and supported detail together. This is not a cache: the
publisher must still establish its own scope and run identity.
Currency and issue selection can change after assessment and must
still be checked before a write.

## Size and failure behaviour

Keep the [handoff limits](0008-live-reports.md). Separate Base64 fields
have separate padding costs:

| Component | Maximum raw bytes | Encoded characters |
| --- | ---: | ---: |
| 1,024 prefix dispositions | 1,024 | 1,368 |
| 4,096 selection records | 16,384 | 21,848 |
| 4,096 group states | 2,048 | 2,732 |
| Total | 19,456 | 25,948 |

Of 32,768 ASCII characters, 6,820 remain for the rest of the JSON,
including field names and punctuation. Reserve up to 65 for the
adapter's run binding. Fit mandatory evidence and decisive findings
before optional diagnostics. The 100-finding limit is a ceiling, not
a guarantee that 100 entries fit. If necessary report incomplete;
never remove evidence to produce a pass.

## One producer verdict

An execution summary can look complete even when a receipt cannot be
encoded. Previously a snapshot could say pass and the encoder could
then return incomplete. This decision supersedes treating a snapshot
as a verdict. It does not change the v4 format or exit mapping.

Preserve diagnostic support for the actual work before hiding private
identities or discarding detail. A failure for one URL cannot explain
another URL's disposition. A combined byte-mismatch finding may cover
several responses only if those responses actually mismatched.
Reset this support with its work, even if a URL recurs.

Independent drafts must own their network values. Frozen containers
alone leave these objects shared and mutable. Copy network values at
the snapshot boundary without copying opaque identity keys. Check
each contributor before collapsing equal public findings for fitting.
On interruption, a selection note still requires room for a selection
after accounting for cells that stopped before selection. Dispute
competing claims together when the known scope cannot fit both.

Use one retention policy during collection and final fitting. Protect
decisive representatives, prerequisites and loss markers. Check the
frozen draft, project receipts and fit the complete line **before**
exposing a verdict. Both stdout and exit status come from that final
value. A consumer still independently verifies the received evidence.
See the [finalisation controls](../evidence-contract.md#producer-finalisation).

## Revision checkpoints

Counting responses across the whole process could allow the first
sweep to mask a missing guard in a later sweep. Keep the fixed-origin
read and the [inherited socket](0011-publication-currency.md), but
distinguish discovery, the first URL guard, actual sweep start, further
URL guards, waiting and final confirmation. The start notification is
an acknowledgement, not a second GitHub read. A guard that used up
the budget before a new sweep started does not discard the previous
sweep. Starting a replacement invalidates its predecessor.

For a conclusive managed publication, the parent checks the discovery
generation, confirmations in the last sweep and separate final reply.
This cannot attest to the timing of a private HTTP operation between
messages. If the trusted parent observes supersession and the child
cannot report it, forward a stop-only superseded report. Do not
fabricate child evaluations. Dropping this signal could allow issue
mutation if the branch subsequently returned to the same commit.
Cancellation and inability to deliver an output remain separate
failure modes. Keep the publisher's own run and revision checks.

### Clarification: publication failures

The [scheduler](0022-publication-scheduling.md) requires rediscovery
before declaring persistent divergence. The receiver must check
for that evidence too.
An initial managed failure proves only the observation. Keep its
supported detail, but mark publication incomplete without a refreshed
result. This changes the assessment, not the reported bytes, command
exit, request schedule or wire version. It does not require a refresh
for a match, a blocked check or a failure of input or authority.

Require the conclusive adapter path as well. An incomplete handoff
does not attest the last sweep or final revision confirmation. Keep
the supported negative observation without treating it as conclusive.
Count discoveries separately from sweeps: when the initial download window
has expired, the first download may follow the second discovery.

**Accepted clarification:** Losing
registration cells alone does not erase a recorded comparison. If
required authority or revision work is itself missing, v4 cannot
support dependent publication results. Report incomplete without them.

## Consequences

A parser can validate encoding and consistency, not the truth of
registry data, actual network activity or the honesty of a compromised
producer. Changing a private URL while preserving the same public
group relationships may be indistinguishable. A pair of matching
commitments is not a signature. The publisher stays site-free and
does not perform a second external audit.

Exercise the [independent model](0020-independent-verification.md)
against actual handoffs, not only local round trips. Include malformed
encodings, substitutions, omissions, competing findings, limits and
valid controls. Treat v3, mixed versions and stale outputs as
ineligible for recovery. Roll back both producers, receivers and
tests together through a protected revert PR. Run a fresh workflow;
never reuse a previous attempt's evidence.
