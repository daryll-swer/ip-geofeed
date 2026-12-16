# ADR 0024: Bounded results and one fixed issue

**Accepted.** Trust the accepted implementation to report its own work,
not to grant itself GitHub permissions. The retired packed receipts could
detect some contradictions but could not prove a request occurred. Trying
to reconstruct execution from diagnostics also conflated logging limits
with missing work. Record evaluations in the loops that perform them;
do not recreate network decisions in the privileged process.

## Handoff

Each check returns one bounded ASCII JSON line. A URL or arbitrary
exception message is never a finding. Count actual distinct work before
redaction. Keep a conclusive negative even when other work is missing.
If one pending lookup has competing named and anonymous attributions,
withhold both and keep independent findings. Zero observed routes warns;
a missing observation is not zero. Findings never confer completion.

The private version 1 [result](../../src/ip_geofeed/results.py) binds
job, revision, checks, findings, outcome and completion. Audit requires
authority, feeds and RPKI; publication requires authority and feeds.
Each check has an expected count and an evaluated count. Unknown scope
uses null and zero, not a successful empty set. Early input errors can
have no checks. A missing evaluation or gap means incomplete even if
another check conclusively failed. Retain that failure for diagnosis.

The site-free CI adapter bounds child runtime and output, checks the
process exit and fixed job scopes, and binds run ID and attempt from
Actions. The child's run field must be null. Both adapter and writer
require canonical encoding, correct identity and a consistent outcome.
Unsupported versions, extra fields or stale bindings cannot prove recovery.
Within the publication job, only the parent reads the GitHub main
reference with a token.
The child receives a narrow current/final query channel, not credentials
or runner file variables. This separates capabilities for trusted code;
a child process is not an OS sandbox against malicious accepted code.

## Diagnostic retention

Resolve disputed attributions before redacting non-public prefixes and
deduplicating. Keep the first-seen order and full public detail up to
100 findings. Above that limit:

1. Keep all actionable records if they fit. Use remaining slots for at
   most one prefix-free notice per informational code. Losing repeated
   informational detail does not make completed work incomplete.
2. If actionable records alone exceed the limit, reserve one slot for
   `detail-limit` and keep a real example of each actionable code.
   Prioritise failure details when filling remaining slots. This result
   is incomplete and cannot establish recovery.

A candidate over the local admission cap produces
`registry-query-count-limit` before network access. Too many distinct
URLs produces `registry-selection-limit`; the offending row contributes
no URLs or completed work. These are local bounds, not registry outages.
Other lookup failures stay generic. Never interpolate exception text.

## Issue writer

An independent permissions-free gate compares repository, ref and event
case-sensitively. Only the separate writer gets issue write access.
It uses a fixed GitHub API origin, validates the workflow and target
issue, and never searches for, creates or replaces a tracking issue.
Require [#14](https://github.com/daryll-swer/ip-geofeed/issues/14),
not a PR, authored by `github-actions[bot]` with the expected first-line
marker defined in [issues.py](../../src/ip_geofeed/github/issues.py).
Stop on missing or altered ownership. The initial gate needs no token;
the serialised writer has contents and Actions read plus issues write.

- Two successful jobs, each clean, complete and bound to this revision,
  run and attempt, permit closure. Informational notices are not warnings.
- Warnings, failures, missing or malformed results require attention on
  a current run. Reopen a closed issue, refresh an open one if needed,
  or do nothing if already correct. Closing updates the state, not the
  old incident text. Superseded runs must not request a change.
- Check run ordering and main currency again before PATCH. Never replay an
  uncertain write. Confirm by reading the intended issue. An unexpected
  marker, identity or state is a notification failure.
- Keep authenticated API traffic on the fixed GitHub origin. The writer
  has 120 seconds, at most three attempts per eligible read and a single
  PATCH attempt. A changed issue or uncertain currency stops the write.
- The GitHub issue update and main ref are not an atomic transaction.
  Recheck after writing. A concurrent supersession requires inspection
  and a current run, not a compensating write from the older job.

If scheduling, credentials or the GitHub API fail, an issue may be stale.
Inspect Actions independently. Never treat the issue state as proof of
publication, route validity or geographic accuracy. Recheck with
[offline handoff tests](../../tests/acceptance/test_handoff.py) and the
[issue tests](../../ARCHITECTURE.md#regression-map), never a live experiment.
