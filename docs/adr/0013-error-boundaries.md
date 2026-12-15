# ADR 0013: Error and resource boundaries

Date: 2026-12-13

Status: Accepted. Clarifies [ADR 0002](0002-independent-validation-and-publication.md)
and the [evidence contract](../evidence-contract.md).

## Context

A malformed IPv6 redirect raised a URL parser exception before the audit
could return a report. Conversely, resolving `https:///moved` against a
base URL silently reused that host and could yield an incorrect pass.
A byte limit alone did not bound a blocking open of
a FIFO. Adding the sizes of the candidate and delegated lists counted the
same prefix twice before checking the discovery limit.

## Decision

Translate expected failures at the boundary that understands them. Do
not catch arbitrary programming errors. Do not put remote values, file
paths or exception text in a public report. An invalid redirect cannot
establish that a publication is wrong. Return incomplete evidence, retain
conclusive findings and continue independent checks within the deadline.
Reject an explicit scheme or network-path reference missing its authority
before joining it to the base URL. Keep ordinary relative redirects.
Revalidate each allowed hop; never send a credential to a feed.

Check the opened descriptor for candidate, comparison and policy input.
Require regular files, reject final-component symlinks and avoid blocking
on a FIFO. Preserve the byte limits and the distinction between unavailable
input and a conclusively invalid file. A comparison baseline remains
advisory. This does not provide a filesystem sandbox, protect ancestor
directories or guarantee a deadline for a stalled filesystem.

Count the distinct union of parsed row prefixes and explicit delegation
prefixes. Reject more than 1,024 distinct prefixes before registry I/O.
A nested prefix remains distinct. Shared work does not relax the rule
against explicit rows in an independent delegation.

### Clarification: combined candidate admission

Previously the offline commands parsed both inputs separately. This
allowed a valid pair of files to exceed the live discovery budget or
claim an independently published child. Apply the [admission table](../evidence-contract.md#candidate-admission)
before external work. Bound the distinct union before inspecting
containment so that unsupported inputs do not trigger unbounded
partition work. Keep the independent receiver checks: a claim of
successful local admission does not prove the accepted revision passed.

## Consequences

Test permitted, malformed and blocked redirects, including a subsequent
independent URL. Test regular files, FIFO, symlink and size boundaries.
Test 1,023, 1,024 and 1,025 distinct prefixes, both families and overlap.
Keep the original network, geography, publication and delegation policies.

## Structured diagnostics and typing

Keep input error code, severity and optional line number as data. Format
the CLI message for people only. Changing a message must not alter the
wire code, and a wire finding must not contain the location text. Preserve
the difference between unreadable input and invalid input. The v3 schema
does not change.

The required strict mypy check also rejects explicit `Any`, types lost
through unfollowed imports and decorated functions with dynamic types.
Apply the same three rules to source, tooling and tests. At external
boundaries prefer explicit narrowing and validation to assertions about
untrusted types. The additional expression-level probe is advisory: mock,
reflection and library types can produce several diagnostics per value.
Do not mask those results with general casts or suppressions.
