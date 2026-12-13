# ADR 0018: Recovery requires policy-derived obligations

Date: 2026-12-13

Status: Accepted. Supersedes the count-only receiver check in
[ADR 0015](0015-authority-scope.md). Retains its Git and identity rules.
[ADR 0021](0021-execution-receipts.md) supersedes the v3 aggregate
decision procedure below. Trusted inputs and policy boundaries remain.

## Decision

Both receivers derive the input obligations from the event commit,
not from the lookup plan, another job's results or the working tree.
Keep the two bounded blobs and canonical candidate and delegation sets.
Order the distinct union by family, network address and prefix length.
Partition each prefix at applicable delegation boundaries. A child
delegation does not transfer the rest of its parent.

The adapter and publisher independently check the authority work and
discovery claims against those obligations. No delegation means every
selected URL must be managed. With a delegation, successful discovery
needs an independent reference. A successful managed portion needs a
managed reference. A missing owned reference may warrant a warning,
never recovery. Reject explicit rows within independent delegations
and conflicting managed and delegated use of one URL as grounds for
success. A shared URL within one class need not be fetched repeatedly.

## V3 decision table

Let S be distinct selected URLs and M distinct managed URLs. Apply
these necessary conditions separately in each mode for clean discovery:

| Accepted input | Necessary totals | Example |
|---|---|---|
| No delegation | S = M > 0 | S=2, M=2 |
| Managed and delegated portions | S > M > 0 | S=2, M=1 |
| Only delegated portions | S > 0, M=0 | Audit may pass; publication warns and skips byte checks |
| Explicit row within one delegation | No pass | Equal prefixes also conflict |

Two adjacent delegated halves can cover a parent without either
containing it. A single delegation containing the parent is different.
Zero selections cannot recover. Owned portions without references
need warnings; redacted prefixes may share one warning. A delegated
portion missing its reference fails discovery.

Where a managed portion exists, M=0 is not a pass. It requires an
`owned-reference-undiscoverable` warning for every managed prefix
label. For example, a mixed parent may have S=1, M=0 when only
the delegated reference exists. Audit must evaluate that feed.
Publication must skip byte checks with `no-managed-publications`.
The adapter forwards justified warnings; the publisher records
attention. Neither a warning nor an unjustified pass permits closure.

There is an upper bound even without knowing registry boundaries.
Each address in a prefix can supply at most one selection in that
prefix's evaluation. Sum the possible cells separately for managed
and delegated portions, accounting for known missing references.
For example, two distinct managed URLs cannot both come from a
single /32 or /128. Do not infer an exact URL count: a cell can
cover many addresses, and several cells can select the same URL.
Use inclusive interval lengths, not address enumeration. A nested
prefix is a separate evaluation. Each distinct missing managed
prefix label accounts for at least one unavailable cell. Match it
to a managed portion of a required event prefix first: an unrelated
label invalidates a positive claim, not the capacity estimate. Count
duplicates and the shared redacted label only once per label.
The producer always includes the canonical prefix for a reference
warning if both endpoints are public. Otherwise it omits the prefix.
The receiver derives the same mutually exclusive labels. Several
hidden prefixes contribute capacity but share a single label; a
warning for it proves one absence, not one per hidden prefix.

The 4,096 limit applies **before** grouping URLs. For each class,
take the greater of its distinct URL count and its minimum required
selections. The two minima together must fit. Count each delegated
span in each query, and each managed span where no missing-reference
warning could explain its absence. A warning can coexist with a
selection elsewhere in that prefix. If a selection detail can only
come from a managed portion, count at least one such selection for
the label, not one per diagnostic. Do not infer how many cells were
missing from one warning.

For example, a delegated /32 within an aggregate needs at least two
selections: one in the parent query and one in its own query. If
both select the same URL, 4,095 other managed URLs still require
at least 4,097 selections. Reject the report even though S=4,096.

The producer checks registration cells, group membership and URL
collisions. Receivers reject impossible totals and contradictory
findings. They cannot distinguish legitimate URL sharing from an
unreported selection or detect an unreported collision from totals.

## Consequences

For example, two selected URLs and one managed URL can describe a
valid split publication, but cannot describe an entirely managed one.
The audit and publication calls need not see identical live data.
Preserve negative findings and the other report's diagnostics if one
claim cannot be corroborated. Unavailable obligations block closure.

`authority-scope-unavailable` means that the accepted inputs could
not be established, including a checkout mismatch at the adapter.
`authority-scope-mismatch` means that a positive report contradicts
the established obligations. The adapter logs the reason and safe
findings, returns 2 and withholds that output. The publisher treats
absent output as `missing-or-invalid-report` and checks supplied
reports itself. It can record a problem, not close the issue.
When accepted scope is known, replace impossible policy details in
the issue with `unverified detail` and the reported severity. Retain
unrelated findings. A single managed address cannot both lack a
reference and supply a selected feed in the same prefix evaluation.
Apply the same rule to delegated addresses. A missing managed
reference does not consume the delegated portion or vice versa.
Without that scope the publisher cannot disprove a negative detail.

V3 totals cannot locate a particular reference within a mixed policy
or prove the identity of completed work. Test correlated wrong claims
through the adapter and the actual recovery decision with a mock writer.
Revert both receivers together via a protected PR.

As in [ADR 0015](0015-authority-scope.md), the site-free readers
derive prefix scope, not geographic validity. For example, a row
with a three-letter country can supply a prefix even though the
required validator and live producer reject its location. Scope alone
cannot detect a false input pass in that scenario.
