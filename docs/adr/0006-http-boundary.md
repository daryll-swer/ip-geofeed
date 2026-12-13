# ADR 0006: Retain one bounded HTTP implementation

Date: 2026-12-13

Status: Accepted. Extends [ADR 0002](0002-independent-validation-and-publication.md#network-and-workflow-boundaries).

## Decision

Keep one reviewed HTTP/1.x response reader in `networking/http.py`. Keep public-address selection, TLS, budgets and GitHub authentication outside framing. Both the dependency-free publisher and external fetches use this reader; they do not share credentials or redirect permissions.

## Alternatives and consequences

[h11](https://h11.readthedocs.io/) could take over parts of framing, but would require an additional runtime dependency in the trusted publisher or two parsers with different acceptance rules. It would not replace address pinning, redirect checks or decoded-size limits. Reject that trade-off at the design stage. This is not a benchmark or a claim of equivalent protocol coverage.

Maintainers own a deliberately restricted reader, including its failure modes. Test fragmented reads, premature EOF, conflicting framing, oversized headers, chunk limits, compression and deadlines offline. A future replacement must demonstrate equivalent resource limits, safe error classification, credential isolation and a reviewed dependency strategy before adoption. Do not add a permissive retry parser.

## Offline comparison

On CPython 3.15.3 the [fragmented-response tests](../../tests/properties/test_http.py) compare valid identity responses against [http.client](https://docs.python.org/3.15/library/http.client.html). A separate offline experiment found that bare `HTTPResponse` returned a body for fixtures with conflicting lengths or both chunked transfer and a length. Our reader rejected them. The library alone also did not enforce the aggregate header budget, a decoded gzip limit or an absolute operation deadline. Replacing the reader would still require those controls. These are observations about the tested calls, not a claim that the standard library cannot be wrapped safely.

To repeat the framing comparison offline, use the conflicting-header fixtures in `test_framing_conflicts_are_rejected_without_selecting_a_header`. Pass fresh fragmented streams to the repository reader and to `HTTPResponse.begin()` followed by `read()`, as in the valid-message test. Compare rejection against returned bytes. Do not require another implementation to continue accepting malformed messages.

The current transport handles one status block, not a chain of interim 1xx responses. When it reads a framed body it ignores trailer values after parsing them and rejects excess bytes already buffered at the end. It does not wait for later surplus bytes: connections are not reused. Keep these limits explicit when evaluating future interoperability changes.
