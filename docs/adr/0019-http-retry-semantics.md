# ADR 0019: One HTTP retry clock interpretation

Date: 2026-12-13

Status: Accepted. Extends [ADR 0017](0017-final-evidence-and-http.md)
to redirects and supersedes separate date parsing for GitHub.

## Context

All five supported redirects followed a delayed Location immediately
in offline tests. At a November 2026 wall time, the public reader
resolved a two-digit year of 71 to 2071. The GitHub reader used
an email parser's fixed pivot and treated the delay as expired.

## Decision

Interpret decimal seconds and the three [HTTP date forms](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7)
once, using the wall clock at receipt. The obsolete two-digit year
rolls back a century only beyond the full 50-year boundary. Convert
valid delays to monotonic scheduling decisions. Validate weekday
spelling but use the calendar date for arithmetic. A disagreement
with the weekday does not override a valid date. A large delay is
not permission to contact the destination at the local time limit.

For 301, 302, 303, 307 and 308 validate the next URL and redirect
policy before waiting. Respect [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3)
before the next request, including across a later poll through a
different destination. Do not sleep through the remaining budget.
Record the selected URL and responding hop's delay on receipt.
Reject a prohibited, cyclic or malformed target without sleeping;
the rejection does not cancel the responder's cooldown. A redirect instructs
this client to delay following that Location. It must not give the
responding server authority to block independent requests to another
URL. A destination which itself returns a transient error can impose
its own delay. Cooldowns are per transport, not host-wide or shared
across workflow runs.

Reject invalid response framing without dropping an already parsed
delay on a public transient or redirect response. Retain that delay
for the selected URL and responding hop, not an uncontacted target.
A repeated singleton header still invalidates the response. Finish
reading the bounded header block to distinguish a unique Retry-After
from a repeated one, irrespective of field order. Do not trust a
partial header block or accept the body on this error path. Truncation
after a known duplicate cannot make the invalid response retryable.
Expiry or connection teardown after a complete redirect head does
not cancel the delay, even if no redirect can be followed. If socket
cleanup also fails, preserve the original protocol error and retry
decision. A cleanup failure alone remains an I/O error.

For GitHub, retain only the cooldown fields from a complete final
header block rejected for repeated singleton fields. Apply the
authenticated retry policy to those fields; a malformed or repeated
Retry-After cannot justify a shorter wait. A present GitHub remaining
balance must be a single ASCII decimal. All-zero balances trigger
primary handling; ambiguous balances block further sends by that
client, including writes. With a final status but an
unfinished or unparseable header block, retain the status for mutation
classification and block further sends by that client. Apply the same
block if a failed exchange loses a 403 body without an explicit
Retry-After. This is local policy: even a future primary reset alone
cannot rule out a longer secondary wait. This may block an ordinary
refusal for the remaining client budget. With an explicit delay,
including zero, still apply any longer applicable primary reset.
A complete ordinary 403 remains a refusal, not a throttle. Do not borrow
interim headers, accept the invalid body or replay a mutation.

For overlapping delays keep the latest expiry, even if an earlier
request ran out of time. A decimal too large to schedule is still
a valid instruction: retain the block, do not fall back to a retry.
Diagnose `http-retry-after-budget-exceeded` separately from
`redirect-not-allowed` or a confirmed content mismatch.

Absent and malformed fields are distinct parser results. Repeated
values are not lists of valid delays. Treat repeats as malformed
before any [field combination](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3):
joining two lines with a comma could manufacture a valid date.
Public transient errors keep
ordinary backoff; a redirect without a usable delay may proceed
after validation. Neither case treats invalid syntax as a valid zero.
Bound each active attempt to 120 seconds. If the wait cannot fit
this attempt, but is at most 120 seconds and fits the operation,
wait against the operation deadline, then start another I/O attempt
at the validated destination. Charge it to the same three-attempt
limit. Preserve visited URLs and redirect count. For instance, a
120-second delay received at second 1 can start another attempt at
second 121 only if the operation deadline is strictly later.
Restarting at the original URL can repeat the same delay forever.
Never extend the operation. If no budget remains, stop with missing evidence.
Delays over 120 seconds are deliberately unsupported within one
acquisition. Later polls still respect the cooldown. They do not
reuse a pending Location, so a persistent over-limit redirect can
remain unverifiable even across a long publication window.
These choices are local policy, not additional HTTP requirements.

GitHub retains its fixed origin, reset timestamps and read budget.
Combine primary and secondary constraints independently. When both
apply, keep the primary label but use the longest wait. Without an
explicit Retry-After, a 429 or an explicit secondary-limit 403 body
still imposes exponential backoff starting at 60 seconds, even with
an expired primary reset. This conservative choice extends the
[GitHub guidance](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#exceeding-the-rate-limit).
Malformed server instructions cannot shorten the wait. A write gets one attempt; use [read-back](0003-issue-reconciliation.md)
if its outcome is uncertain. Only protocol parsing is shared.

## Verification

Use fragmented synthetic replies and independently controlled clocks.
Test exact boundary seconds, rotating and forbidden targets, repeated
fields, overflows and insufficient budgets. Check public and authenticated
clients separately. Roll back both callers and the parser together.
