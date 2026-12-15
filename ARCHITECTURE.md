# Geofeed architecture

The operational unit is a Git checkout. [README](README.md) covers setup; [AGENTS](AGENTS.md) covers diagnosis and boundaries. [PLANS](PLANS.md) records rollout evidence.

## Entry points and dependencies

The POSIX [launcher](geofeed) selects the interpreter and executes [src](src/__main__.py) in isolated mode. [Runtime](src/ip_geofeed/runtime.py) verifies the pin and flags. [Dispatch](src/ip_geofeed/cli.py) loads just the command selected. Development commands explicitly load checkout tooling without exposing the repository root as a general import directory.

| Command | Owner inside `src/ip_geofeed/` unless stated | Effect |
| --- | --- | --- |
| `validate`, `compare` | `geofeed/comparison.py`, `files.py`, `parser.py`, `geography.py` | Read candidate, policy and optional comparison; never rewrite data |
| `audit` | `operations/publication.py` and `operations/audit.py` | Check authority, selected publications and observed route origins |
| `verify-publication` | `operations/publication.py`, `publication/verification.py`, `publication/schedule.py`, `publication/cache.py` | Check accepted main bytes and poll managed publications |
| `reconcile-issue` | `github/issues.py`, `reporting.py`, `currency.py`, `client.py` | Check reports, run identity and issue state before an authorised mutation |
| `inspect-evidence` | `operations/inspection.py` | Decode a bounded local v4 report without credentials, site packages or network access |
| `check-runtime` | `operations/maintenance.py` | Query Python.org for stable releases; no geofeed report or pin change |
| `ci-live` | Repository `tools/live_checks.py`, `github/currency.py` | Run isolated checks, answer trusted revision requests and export validated job outputs in CI only |
| `bootstrap`, `test`, `check` | Repository `tools/` | Provision pinned tools or exercise offline gates |

`domain/` defines network ranges, policy, input errors and public reports. Keep it independent of I/O adapters. `authority/` interprets APNIC registration, RPSL, reference precedence, containment and RIPEstat evidence. `networking/` owns deadlines, address checks, dialling, WHOIS, HTTP framing and transport. Workflow permissions are enforced by GitHub, not by import boundaries.

## Data and trust boundaries

[ADR 0017](docs/adr/0017-final-evidence-and-http.md) covers equal-range
WHOIS precedence, bounded interim HTTP responses, public retry delays
and the final revision check. These decisions do not specify the
report format or the authenticated publisher's retry policy.

[ADR 0019](docs/adr/0019-http-retry-semantics.md) separates protocol
parsing in `networking/protocol.py` from scheduling. Public redirects and transient responses use
the transport's monotonic deadlines. GitHub consumes the same delay
syntax but owns authentication, throttle classification and write
reconciliation. A shared parser does not grant redirect permission.

[ADR 0013](docs/adr/0013-error-boundaries.md) covers regular-file inputs,
malformed redirects and the 1,024-prefix limit on the distinct union of
candidate and delegation scopes. Sharing a lookup does not authorise a row.

1. The required `validate` job checks candidate and policy independently of historical availability. Compare semantic rows only when both inputs are usable. Do not confuse this with the accepted-byte check. See [ADR 0007](docs/adr/0007-independent-comparison.md).
2. Unprivileged live checks discover URLs from APNIC, not documentation. Check public DNS answers and pin the address for each connection, including redirect targets. Bound DNS to 12 seconds, headers to 64 KiB and bodies to 20 MiB. Allow five redirects and up to three 120-second I/O attempts shared by retries and delayed redirect continuations within the outer budget. Ordinary audit: 15 minutes. Managed publication: two hours. Preserve incomplete and superseded outcomes. See [ADR 0002](docs/adr/0002-independent-validation-and-publication.md).
3. Treat JSON reports as untrusted input. The trusted main publisher alone receives issue-write capability. It uses a fixed GitHub origin, 120 seconds overall, 30 seconds per exchange and at most three eligible read attempts. Recheck freshness before mutations, send once, reconcile uncertain outcomes by reading. There is no atomic transaction with GitHub branch state. See [ADR 0003](docs/adr/0003-issue-reconciliation.md).
4. Release drift is a separate maintenance finding. Never classify it as a network incident.

The [candidate admission table](docs/evidence-contract.md#candidate-admission)
is implemented by `admit_candidate` in `geofeed/scope.py` for both
offline commands and the live input stage. It needs
only parsed local data. Do not embed it in the CSV reader: comparison
baselines and independently managed publications have different scopes.
Receiver checks use the accepted Git blobs, not a producer verdict.

## Routing evidence

[Routing](src/ip_geofeed/authority/routing.py) checks the RIPEstat envelope and all covering payloads before deriving one typed result per route. [Evidence](src/ip_geofeed/authority/evidence.py) caches only corroborated results for the exact network within one origin's audit or discovery. [Audit](src/ip_geofeed/operations/audit.py) translates that result into zero, one or two findings. [Lease authorisation](src/ip_geofeed/authority/authorisation.py) uses the same decision on eligible supporting routes, not a requirement to announce each geographic row. See the [decision table](docs/adr/0002-independent-validation-and-publication.md#clarification-corroborating-route-evidence).

Keep private route evidence independent of the bounded public finding
list. The [producer](src/ip_geofeed/domain/reports.py) checks the
plan and individual attempts against observed routes before the
[encoder](src/ip_geofeed/evidence/encoding.py) can issue receipts.
The draft keeps a private reference to the original route evidence
to detect changes between collection and finalisation. This is not
an independent observation or part of the public report.
On receipt [route_findings.py](src/ip_geofeed/evidence/route_findings.py)
checks [which reasons can coexist](docs/evidence-contract.md#route-diagnostic-consistency)
using only reported identities, work and commitments. Qualification
belongs in evidence verification, not Markdown rendering. The
[finite assignment model](tests/reference/route_findings.py) tests
compatibility independently by trying possible assignments.

## Report handoff

[ADR 0021](docs/adr/0021-execution-receipts.md) separates private
execution from public evidence. `domain/obligations.py` owns policy
partitions and registration coverage. `domain/execution.py` records
logical work, `domain/findings.py` defines diagnostic vocabulary and
`domain/reports.py` freezes a private execution draft. It has no
verdict. `domain/retention.py` owns the rules for removing optional
detail during collection and fitting. `evidence/receipts.py` defines
public records. `evidence/encoding.py` projects actual identities and
fits the final line. Receivers share the packed format and commitments
in `evidence/receipts.py`, not the producer's projection, retention
or verdict. The adapter also acts as a producer when recording its
own confirmed supersession; that path cannot authorise a write.
Keep authenticated operations out of the evidence modules.

Follow one [receiver assessment](docs/evidence-contract.md#receiver-assessment)
through the following steps in `evidence/`:

1. `decoding.py` checks the wire shape and expected binding. It calls
   `execution_checks.py` for finding rules, prerequisites, consistency
   with work and independent outcome reconstruction.
2. `validation.py::assess_report` takes that decoded value and this
   receiver's accepted inputs. `corroboration.py` indexes selections
   against policy partitions and checks capacity and scope. An
   unavailable policy is not an empty policy.
3. The assessment keeps the report, separate scope, routing and
   terminal problems and the supported findings. `github/reporting.py`
   renders it without another decision. `github/issues.py` alone
   combines the two modes with current workflow and issue state.

Corroborate disposition and diagnostic severity even for single-item
work. Do not infer correctness from matching totals or a truncation
marker. The [receipt controls](tests/properties/test_receipt_consistency.py)
exercise contradictory attributions and neighbouring valid cases.

`evidence/finding_contracts.py` checks [recognised diagnostics](docs/evidence-contract.md#recognised-diagnostics)
against their possible sources, including transformed parser codes
and request interruptions. This is separate from checking whether a
specific receipt supports a claim. A permitted severity is not proof
that the operation ran. `evidence/operation_findings.py` checks
single-operation stops, joint registration demand and covering-lease
consistency. `evidence/registration.py` allocates the claims to
eligible queries and receipt slots under bounded search. Derive
query eligibility from trusted scope, not the number or order of
claims. The audit
shares one `authority/evidence.py` result cache across route validation
and discovery. Never combine cache evidence across modes.

Trace [terminal outcomes](docs/evidence-contract.md#terminal-diagnostic-compatibility)
to the producer that can establish them: `operations/publication.py`
for input exits, `authority/discovery.py` for a registration cell,
`operations/audit.py` for a grouped fetch and
`publication/verification.py` for the last sweep. Receivers use
`evidence/terminal_findings.py` for input stops and URL assignments,
and `evidence/corroboration.py` for the accepted partition bounds.
They must not rerun those operations or let issue formatting decide
which evidence is compatible.

In [discovery](src/ip_geofeed/authority/discovery.py), registration
identity is local to a cell. Lease evidence is cached by span within
one query. A reference may be inherited without inheriting the
ancestor's registration identity. See [authority policy](docs/adr/0002-independent-validation-and-publication.md).

[ADR 0016](docs/adr/0016-publication-integrity.md) binds both local
publication inputs to the event commit. Managed comparisons use full
responses, not cached bodies. The first polling phase yields to
rediscovery without reducing the revision channel's outer deadline.
The launcher disables site packages in the CI parent from process start;
only the credential-free live children need the ISO data.

[Publication scheduling](docs/adr/0022-publication-scheduling.md) is
split at the I/O boundary. `publication/schedule.py` takes an immutable
poll state, a result and a monotonic clock reading. It returns the next
state and action. Discovery generation and sweep number distinguish
retries from replacement work. `publication/verification.py` executes
the action, holds private results, checks revision currency and updates
the report. Neither a planned fetch nor a scheduled wake counts as an
evaluation. Cache metadata can affect the wait, never the byte verdict.

PRs run only the audit. On trusted main events the [workflow adapter](tools/live_checks.py) receives a read-only token. It checks the fixed main ref against the event SHA on demand. The audit and publication processes receive neither the credential nor the job output file path. Only publication can request a fresh verdict over an inherited socket. Local verification uses public reads. See [ADR 0011](docs/adr/0011-publication-currency.md) for budgets and failure handling.

The [publisher gate](docs/adr/0010-workflow-contracts.md#publisher-context)
checks repository, ref and event independently of the audit. A failed
audit can trigger reconciliation; a failed identity check cannot.
The gate grants no authority to reuse reports from a different attempt.

The two live operations emit [version 4 JSON](docs/evidence-contract.md) on stdout. The adapter checks the current invocation and exit status before passing each stamped result as a separate job output. It never reads a persisted report. The adapter and the privileged publisher each apply the [report validator](src/ip_geofeed/evidence/validation.py) to untrusted JSON. Only the publisher receives issue credentials. A process exit of zero alone cannot establish recovery.

[Report](src/ip_geofeed/domain/reports.py) binds the mode and revision
before collecting plans, attempts, results and diagnoses. Finalisation
checks both the draft identity and the original evidence behind it.
Copying completed work into a different draft must not grant a pass.
Each snapshot owns its network values. Public message deduplication
does not replace checks on the work behind each finding. Receivers
check that interrupted queries leave room for an uncommitted selection
after accounting for mutually exclusive cell outcomes.
Rediscovery resets
authority and dependent work together. A draft contains private
identities: never log it or use it as a public report. Only
[finalisation](docs/adr/0021-execution-receipts.md#one-producer-verdict)
produces the immutable public result, its ASCII text and matching exit.
The CLI and the adapter's synthetic supersession path use this same
operation. See [handoff limits](docs/adr/0008-live-reports.md) and
[stage obligations](docs/adr/0009-execution-evidence.md).

RPKI work requires matching origin counts and separate observed and evaluated set commitments. [ADR 0012](docs/adr/0012-evidence-integrity.md) separates observation freshness at evaluation from later publication latency. Discovery distinguishes all selected URLs (audit) from managed URLs (publication). The consumer checks cross-stage evidence and derives the verdict again because JSON crosses a privilege boundary. Internal consistency cannot attest to external truth. [Independent tests](tests/properties/test_completeness.py) construct wire examples without the producer.

For [authority scope](docs/adr/0015-authority-scope.md), the input defines
the required identities independently of discovery. Both CI receivers
derive [policy obligations](docs/adr/0018-policy-obligations.md) from
the event revision. A matching pair of reports is insufficient on its
own. Recovery is a decision on evidence;
issue rendering cannot grant permission to close.

The receiver distinguishes an observed mismatch from a conclusive
publication failure. It checks the final discovery generation in the
report assessment. Rendering preserves qualified details even when
missing refresh evidence makes the stage incomplete. Incomplete
handoffs bypass the adapter's conclusive session check, so a second
discovery alone cannot establish a confirmed negative.

Within `geofeed/`, `records.py` reads CSV records and canonicalises
prefixes using the standard library. `parser.py` adds geography checks.
`files.py` reads bounded revision blobs and validates policy; `scope.py`
derives the producer obligation and separately loads receiver inputs.
`domain/obligations.py` represents the immutable policy partitions.
This keeps ISO imports out of the publisher.

## Offline verification

The [reference specification](docs/adr/0020-independent-verification.md)
uses standard-library sets and decision rules independently of production.
Only tests compare model results with the real execution paths. Do not
import production decisions into the oracle or use a test generator in
live commands. The helper packages are not extra test suites.

The [diagnostic model](tests/reference/diagnostics.py) describes
allowed placements and minimum work independently of receiver code.
[Diagnostic tests](tests/properties/test_diagnostic_contract.py)
compare these decisions with the real checks, separately from
full-report eligibility. A permitted label does not establish which
query, group or route could have supplied it.

[ADR 0014](docs/adr/0014-verification-strategy.md) records the shared
inventory, independent controls and trade-offs of the current tools.
Architecture checks use the same strict traversal for source, tooling
and tests. Their static import graph is not runtime access control.
The architecture suite builds one syntax tree per module for its own
read-only checks. Temporary inventory fixtures always traverse afresh.

[Workflow contracts](docs/adr/0010-workflow-contracts.md) parse the three reviewed workflows only in offline tests. They check execution and permission invariants alongside actionlint, without importing the YAML parser into any live command.

The required job runs the candidate's own verifier. A passing result
is not independent evidence that the candidate retained the checks.
Review changes to the launcher, verifier, dependencies, test inventory
and workflows against the accepted base. The test process audit hook
detects accidental network use in that process only; it is not an OS
sandbox and does not enforce isolation for subprocesses. Keep child
commands and fixtures under review.

[Verification](tools/verification.py) checks the Git and working-tree test inventories before importing the selected suites. It loads modules by qualified name inside the offline guard, then runs the standard library test runner. The [coverage collector](tools/statement_coverage.py) owns monitoring and critical statement thresholds. Both use the [source walker](tools/inventory.py) to reject symlinks and surface directory read failures. The quality commands and limited secret scan remain separate from the test result.

[Import contracts](tests/contracts/test_architecture.py) check that local validation cannot reach live adapters through the inspected imports, unprivileged live operations do not import the issue writer and only the CLI's developer dispatch imports tooling from the source package. Static checks cannot prove the absence of arbitrary dynamic imports or enforce runtime permissions. See [ADR 0005](docs/adr/0005-strict-verification.md).

## Maintenance decisions

The [engineering review](docs/reviews/2026-12-13-hardening.md) records the baseline findings. [ADR 0005](docs/adr/0005-strict-verification.md#verification-failure-modes) describes the verification rules. [ADR 0013](docs/adr/0013-error-boundaries.md#structured-diagnostics-and-typing) records the stricter mypy gates and the advisory expression probe.

[Source package](docs/adr/0004-source-package.md) · [Strict verification](docs/adr/0005-strict-verification.md) · [HTTP boundary](docs/adr/0006-http-boundary.md). The [original CI decision](docs/adr/0001-geofeed-ci.md) is historical. Change entry points, workflow callers, documentation and contract tests together.
