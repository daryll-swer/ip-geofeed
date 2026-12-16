# ADR 0016: Publication evidence and trusted execution

Date: 2026-12-13

Status: Accepted. Clarifies [publication](0002-independent-validation-and-publication.md),
[revision currency](0011-publication-currency.md) and [issue reconciliation](0003-issue-reconciliation.md).
Originally retained v3. [ADR 0021](0021-execution-receipts.md) replaces
the wire format, not the byte comparison or currency rules.

## Context

An offline two-URL poll exposed a false pass. The first URL matched while
the second lagged. On the next poll the first had different bytes but
returned 304 for a weak validator. Reusing its previous body allowed the
second URL's new match to complete the check. Separately, a slow poll
could spend the time intended for final discovery.

## Evidence for publication

Read the candidate CSV and policy as bounded regular files. Publication
requires both byte strings to match their respective blobs at the same
accepted commit. Override paths select local inputs, not alternative Git
objects. Validate the same bytes used for comparison. A proven mismatch
is a failure even if the other working file or Git blob is unavailable.
A malformed policy remains a failure even if the CSV is unavailable.
Parse first when both files are readable. Otherwise compare the available
pair if policy parsing did not already fail. Absence alone is incomplete. Neither outcome is permission
to start live checks. Ordinary audit and advisory comparison retain their
different input contracts.

Require a successful full response body for every managed URL in a
successful sweep. Compare decoded bytes, preserving comments, ordering
and line endings. Do not reuse previous bodies or send validators.
[RFC 9110 section 13.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2)
allows weak comparisons for cache validation; a 304 is not a byte witness.
Treat an unexpected 304 as unavailable evidence. Request revalidation
using [Cache-Control: no-cache](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.1.4)
throughout the redirect chain. This does not prove origin freshness or
an atomic observation of every URL. Retain bounded backoff and freshness
delays. Larger transfers are preferable to false confirmation.

Reserve the smaller of ten minutes and one quarter of the initial
effective window for rediscovery and final comparison. Do not let early
downloads or retries exhaust that reserve. Recheck currency and replace
the selection and its work accounting before the final sweep. A polling
cutoff is not the outer deadline. Never shorten the revision channel to
the download cutoff: a timeout closes that channel. A slow registry,
an unavailable revision or insufficient time can still prevent a verdict.
Require separate final currency confirmation. Never extend the two-hour
window, invent a match or treat an interrupted download as a mismatch.

## Trusted processes

Start the CI parent without [site initialisation](https://docs.python.org/3.15/using/cmdline.html#cmdoption-S).
It may import the standard library and reviewed checkout code, not ISO
packages. The separate audit and publication children use the pinned ISO
dataset but never receive the ref credential or job output path. These
are dependency and environment boundaries, not an OS sandbox.

Treat every HTTP 500 through 599 response to an issue mutation as
ambiguous, whether or not it would qualify for a read retry. Send the
mutation once. Verify its effect with the existing bounded read-back;
fail visibly if the intended state cannot be confirmed. A known
rejection such as 429 is not a successful or ambiguous write.

## Verification and rollback

Use fake clocks, HTTP responses, Git inputs and synthetic tokens.
Exercise changing bodies, changed selections, slow responses across the
cutoff, missing policy, lost currency and ambiguous issue outcomes. Keep
valid controls for each boundary. Verify both PR and trusted main paths
before declaring success. Revert through a protected PR, keeping the
launcher, import contracts, execution code and tests together.
