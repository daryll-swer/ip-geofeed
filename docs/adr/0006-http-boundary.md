# ADR 0006: Retain one bounded HTTP implementation

Date: 2026-12-13

Status: Accepted. Extends [ADR 0002](0002-independent-validation-and-publication.md#network-and-workflow-boundaries).

## Decision

Keep one reviewed HTTP/1.x response reader in `networking/http.py`. Keep public-address selection, TLS, budgets and GitHub authentication outside framing. Both the dependency-free publisher and external fetches use this reader; they do not share credentials or redirect permissions.

## Alternatives and consequences

[h11](https://h11.readthedocs.io/) could take over parts of framing, but would require an additional runtime dependency in the trusted publisher or two parsers with different acceptance rules. It would not replace address pinning, redirect checks or decoded-size limits. Reject that trade-off at the design stage. This is not a benchmark or a claim of equivalent protocol coverage.

Maintainers own a deliberately restricted reader, including its failure modes. Test fragmented reads, premature EOF, conflicting framing, oversized headers, chunk limits, compression and deadlines offline. A future replacement must demonstrate equivalent resource limits, safe error classification, credential isolation and a reviewed dependency strategy before adoption. Do not add a permissive retry parser.
