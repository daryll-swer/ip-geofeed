# ADR 0017: Final publication evidence, WHOIS precedence and HTTP responses

Date: 2026-12-13

Status: Accepted. Extends [discovery](0002-independent-validation-and-publication.md),
[HTTP framing](0006-http-boundary.md) and [publication](0016-publication-integrity.md).

## Final publication evidence

A fresh sweep started with 45 seconds left could spend the entire
remainder downloading, leaving no time to confirm the accepted revision.
Reserve time for the final revision check separately from rediscovery.
Bound download completion, not just the start time. Account for a regular revision
lookup as well as the final one: either can need up to 45 seconds.
Keep the outer deadline for revision checks, including the private
channel. Very short windows can still be insufficient for a verdict.

In a full 7,200-second window the planned rediscovery point is 6,600.
Cap the planned last wake at 7,095, allowing a 15-second lead before
the ordinary check start cutoff at 7,110. The download completion
deadline is 7,155. These are scheduling limits, not guaranteed response times.
The trade-off is less time for late convergence. With many URLs or
slow discovery, a partially completed sweep may still be inconclusive.

For shorter windows, reserve the smaller of 600 seconds and a quarter
of the window for rediscovery. Within that phase allow up to a third
each for starting the regular check and confirming the final revision,
capped at 45 seconds each. The first refreshed sweep can use these
proportional limits. Do not start optional repeat lookups in the last
90 seconds before either rediscovery or final expiry. For example,
with 120 seconds available, rediscover at 90
and confirm the refreshed result without another sweep. Test a late
wake, lost or superseded currency and interrupted replacement separately.

When no new sweep starts, assess the last post-rediscovery sweep. Once
a replacement starts, missing bodies are missing evidence. Do not reuse
earlier results to fill gaps, assume that divergence persisted or treat
a timeout as a match. Lost currency still blocks a verdict. These checks
are observations, not an atomic snapshot or a guarantee of convergence.

## Equal-range references

[RFC 9632 section 3](https://www.rfc-editor.org/rfc/rfc9632.html#section-3)
defines the legacy case-sensitive `Geofeed ` marker, explicit attribute
precedence and reference selection. The validator does not verify
signatures. It cannot implement preference for a verified signed feed.

Our unsigned policy orders equal-range WHOIS records before selecting
a URL. A newer record without a reference must not revive an older
URL. If timestamps do not establish precedence and the references
disagree, including presence versus absence, report incomplete evidence.
Do not choose by response order. Identity conflicts still block selection.
A missing WHOIS reference does not disprove an independent RDAP link
or bar normal inheritance from a covering object. Ambiguity does.

## HTTP boundaries

Consume [informational responses](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.2)
on the same stream and deadline as the final response. Accept at most
eight interim heads. Charge all status lines, fields and their delimiters
to one 64 KiB budget across interim and final heads. Discard interim
metadata. Reject upgrades and interim
[Content-Length](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6)
or [Transfer-Encoding](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1).
Only the final status can establish an HTTP result. If a write loses
the final reply, use [read-back](0003-issue-reconciliation.md), never
replay the mutation.

Validate [message framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3)
even when the body will not be read. An ambiguous redirect or error
response cannot establish a target or a conclusive mismatch. Keep
an [empty query distinct from an absent query](https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.3)
when constructing the HTTPS request target.

For public transient responses, respect
[Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3)
including [429](https://www.rfc-editor.org/rfc/rfc6585.html#section-4).
Use elapsed time for scheduling, converting an HTTP date at receipt.
For two-digit years use the [HTTP rolling 50-year rule](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7),
not a fixed email date pivot.
Retain ordinary backoff as a minimum. If the delay exceeds 120 seconds
or would exhaust the remaining budget, do not retry early. Report
missing evidence. Remember the earliest permitted request time for
both the selected URL and the throttled destination, so rotating a
redirect target cannot bypass the delay on a later poll. This is not
a host-wide or cross-job limit. Keep authenticated
GitHub throttling separate. These are local resource and retry policies.
[ADR 0019](0019-http-retry-semantics.md) extends the delay rule to
redirects and shares HTTP date interpretation with GitHub.

## Verification and rollback

Use synthetic clocks, registrations and fragmented streams. Reverse
record order, vary reference presence and timestamps, stop between
response heads and test a delayed target through a redirect and a later
poll. Check both current and superseded revisions. Revert through a
protected PR; never edit the feed or registry to silence an audit.
