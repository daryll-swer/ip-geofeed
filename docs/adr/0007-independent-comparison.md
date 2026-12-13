# ADR 0007: Historical comparison is advisory

Date: 2026-12-13

Status: Accepted. Extends [ADR 0002](0002-independent-validation-and-publication.md).

## Context

Applying today's parser and ISO dataset to an earlier revision can reject an
otherwise valid correction. A comparison requires two readable datasets;
validating a candidate requires only the candidate and current policy.

## Decision

Validate the candidate and policy first. Reject malformed candidate data and
invalid policy regardless of the prior revision. Compare a valid candidate
with a bounded local file or the geofeed blob of a full Git commit ID.
Check the blob size before extracting it. Do not fetch a missing revision
over the network or accept an arbitrary Git expression.

Report prefix additions, removals and changed location fields. Distinguish
formatting or comment changes from semantic changes. A missing, empty,
oversized, obsolete or invalid baseline produces a comparison warning, never
an invented empty dataset. Unexpected implementation errors still fail CI.

## Alternatives and consequences

Requiring the baseline to pass would obstruct corrections. Parsing past
revisions with historical code would execute code outside the reviewed
candidate and make reproduction harder. When comparison is unavailable,
review the Git diff directly. This decision does not weaken the exact-byte
comparison of accepted publications or make the comparison a substitute for it.

## Verification

Exercise valid and invalid candidates against working and unavailable bases
through the CLI. Include semantic, byte-only and identical pairs. Assert that
over-limit Git objects are refused before reading their bodies.
