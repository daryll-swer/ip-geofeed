# ADR 0009: Explicit execution evidence and report schema v2

Date: 2026-12-13

Status: Accepted. Supersedes the v1 completion and validation rules in
[ADR 0008](0008-live-reports.md).
[ADR 0012](0012-evidence-integrity.md) supersedes the v2 envelope version
and observation format. The decision table below still applies.
[ADR 0015](0015-authority-scope.md) requires independent input corroboration
before the authority counts below can support recovery.
[ADR 0021](0021-execution-receipts.md) replaces aggregate-only completion
evidence, not the stage prerequisites or outcome precedence.

## Decision

A warning could mask an unevaluated stage because v1 treated finding
severity as progress. A special check for positive BGP observations did
not cover other stages or partial work within a loop. Record execution
separately from findings. A finding cannot complete a stage.

Plan distinct work before iteration. Count an attempt once per identity,
not once per request, finding or retry. A conclusive negative counts as
evaluated; an unavailable response does not. Counts must be non-negative
integers, never booleans. Unknown scope is not zero. For known scope,
`evaluated <= attempted <= expected`. Equal counts alone cannot replace
an explicit completion transition. Never export identifiers such as URLs
from the private work sets.

## Reading a snapshot

The JSON object carries `version: 2`, `mode`, `revision`, `outcome`, `stages`,
`findings`, `observations` and `discovery`. CI requires the current full
commit ID. Only the audit reports BGP observations. Discovery counts
`selected_urls` and `managed_urls` separately; an unavailable discovery
snapshot is not a pair of zeroes.

Every mode-specific stage has a state, reason and work counts. For example,
one pending lookup and two unattempted routes leave this RPKI stage incomplete:

```json
{"state":"incomplete","reason":"work-incomplete","work":{"expected":7,"attempted":5,"evaluated":4}}
```

`complete` means conclusive, not necessarily successful. Its reason is
`null`. Check findings for proven failures. `incomplete` can mean unknown
scope, missing evaluations, unexpected identities or conflicting counts.
An interruption after evaluating the last item but before `finish` is
`work-unfinished`, even when all three counts match. The authority query
budget is 1,024 candidates and the selection limit is 4,096. A larger
input can identify excess work but cannot claim to have completed it.
`skipped` requires a specific prerequisite below. Expect zero for a
corroborated empty set and `null` for a blocked, unknown scope.
`superseded` requires positive evidence of a stale revision, not a failed
currency lookup. Preserve work already attempted when polling is stopped.

## Decision table

| Prerequisite or event | Obligation and terminal result |
| --- | --- |
| Invalid candidate, policy or accepted-byte mismatch | Input failure; skip dependent work. Unreadable input is incomplete instead. |
| Input warning | Continue all applicable work. No downstream skip is justified by a warning alone. |
| Audit: valid non-empty BGP snapshot | Evaluate every distinct observed origin prefix, not every path, feed row or lease lookup. |
| Audit: empty snapshot | Warn; explicitly skip RPKI only. |
| Audit: unavailable BGP | Incomplete; block RPKI but still attempt independent registry and feed work. |
| Authority | Check the union of feed and delegated prefixes. A prefix requires all applicable registration cells. Partial evidence cannot be reported as full coverage. |
| Audit: selected feeds | Evaluate every distinct selected URL, including applicable delegated scope checks. A conclusive authority failure does not excuse ignoring available selections. |
| Audit: no selections | Justify the absence through discovery. Missing owned references warn; failed or interrupted discovery cannot become a clean empty result. |
| Publication: current revision | Check managed URLs only. Block verification on failed or incomplete authority. Warn if successful discovery yields no managed URL. |
| Publication: rediscovery | Replace authority and dependent work together. Results from the old selection cannot complete the new one. |
| Publication: conclusive result | Require current revision confirmation. A complete byte mismatch survives optional parse limits; a missing body does not prove a mismatch. |
| Lost currency or budget | Incomplete on unavailable evidence. Confirmed supersession prevents issue mutation. |
| Other interruption, unexplained omission or loss of actionable findings | Incomplete even alongside warnings or confirmed failures. Retain decisive evidence within the report limits. |

## Trust boundary

The workflow adapter checks one ASCII JSON line and the exit code from
the same invocation. Both it and the publisher validate untrusted evidence
against the mode and revision. Reject v1, contradictory or missing reports;
never substitute a previous result. Counts check internal consistency, not
whether a remote service was actually contacted or told the truth.

Supersession (3) takes precedence over incomplete evidence (2), then
confirmed failure (1), then warning or pass (0). Only two current, complete
passes permit issue closure. Keep the 100 findings and 32,768 characters
per report limits, excluding the newline. See [issue reconciliation](0003-issue-reconciliation.md).

## Maintenance

Change producer, adapter, publisher, fixtures and documentation together.
Roll back the same set through a protected PR; never mix versions. Extend
this table and the [independent controls](../../tests/properties/test_completeness.py)
before adding a new execution path. Check the real invocation separately
from synthetic malformed reports.
