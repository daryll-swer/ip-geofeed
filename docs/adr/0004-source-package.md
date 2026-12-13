# ADR 0004: Run one source package from the checkout

Date: 2026-12-13

Status: Accepted. Replaces the flat script layout, not the operational decisions in [ADR 0002](0002-independent-validation-and-publication.md) or [ADR 0003](0003-issue-reconciliation.md).

## Context

CSV validation, live evidence, publication and issue mutation need different dependencies and privileges. Importing neighbouring scripts by filename made import order and the caller's working directory part of the interface.

## Decision

Expose one executable, `./geofeed`. Execute the explicit source directory under isolated CPython. Use qualified imports within the package, inert package initialisers and lazy dispatch across privilege boundaries. Separate local policy and parsing, evidence acquisition, protocol handling, publication and reporting. Keep the commands and workflows in the same change. See [architecture](../../ARCHITECTURE.md).

## Alternatives and consequences

No compatibility wrappers, editable install, published wheel or general-purpose framework. This is an operational checkout, not a shared library. A checkout and POSIX shell are required; previous command paths intentionally stop working. JSON report modes and outcomes remain stable. Tests must exercise the executable, not just imported helpers. Revert the whole cutover through a protected PR if necessary.
