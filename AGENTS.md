# AGENTS.md

## Purpose and Recovery

This repository publishes public RFC 8805 geofeed data for AS149794. Treat it as operational network data; preserve correctness over cosmetic geolocation.

Read this file, any `RESUME.md`, [PLANS.md](PLANS.md), [ARCHITECTURE.md](ARCHITECTURE.md) and the ADRs relevant to the task, in that order. Inspect `git status --short --branch`, `git diff`, `git diff --cached` and affected code before editing. Preserve user changes. [ADR 0001](docs/adr/0001-geofeed-ci.md) describes the superseded design, not current validation guarantees.

Keep task progress, actual test results, unresolved risks and the next action in PLANS.md. Keep durable decisions in ADRs. Recorded validation is historical evidence; rerun drift-prone external checks. Do not assume Markdown files load automatically.

## Publication Endpoints

- Operator convenience URL: https://www.daryllswer.com/geofeed
- Raw publication: https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv
- Repository: https://github.com/daryll-swer/ip-geofeed

These are descriptive links, not validator inputs or fallback URLs. Discover applicable geofeed references from APNIC at runtime. Geofeed authenticity remains unsigned; HTTPS registration corroboration does not authenticate a URL learned through plaintext WHOIS.

## File Map

- `geofeed.csv`: public IPv4/IPv6 data; preserve CRLF bytes for this publication.
- `geofeed`, `src/__main__.py`, `src/ip_geofeed/cli.py`: only supported command path. Dispatch imports only the selected operation.
- Under `src/ip_geofeed/`: `domain/` owns shared types, reports and policy; `geofeed/` owns ISO validation, parsing, file and Git inputs and comparison.
- `networking/` owns DNS, pinned connections, HTTP, WHOIS and deadlines. `authority/` owns APNIC identity, coverage, selection, lease evidence and RIPEstat results.
- `geofeed/records.py` owns shared CSV and prefix syntax. `geofeed/scope.py` owns input obligations and event scope; see [ADR 0015](docs/adr/0015-authority-scope.md).
- `evidence/` owns receipt types, encoding and independent validation.
  `operations/inspection.py` decodes local reports. Keep both site-free.
- `operations/` coordinates audits, publication reports and release checks; `publication/` checks exact bytes and convergence. `github/` owns currency, authenticated API operations, safe issue rendering and reconciliation.
- `tools/bootstrap.py` provisions tooling; `tools/verification.py` owns offline discovery and quality gates; `tools/statement_coverage.py` owns monitoring and statement thresholds. `pyproject.toml` owns lint and typing policy.
- `./geofeed ci-live` dispatches to `tools/live_checks.py` in the read-only live job. It isolates the [trusted revision reader](docs/adr/0011-publication-currency.md) from the audit and publication commands. Do not use it as a local operator command.
- `geofeed-policy.json`: reviewed prefix delegations and HTTPS-port exceptions, never feed URLs.
- `requirements.txt`: hash-pinned ISO data. `requirements-dev.txt` and `tools/bootstrap.py` pin the quality tools. Install only inside the ignored `.tooling/` directory.
- `.python-version` and `src/ip_geofeed/runtime.py`: single supported CPython release and enforcement. `./geofeed check-runtime` checks the published stable release; it never changes the pin.
- `.gitattributes`: preserves the committed CSV's CRLF bytes.
- `tests/`: offline fixtures, boundary cases and security regression tests.
- `tests/reference/`: [independent evidence model](docs/adr/0020-independent-verification.md).
  Keep production imports and shared fixtures out of it. Use
  `tests/support/` for test infrastructure, not for expected decisions.
- `.github/workflows/validate.yml` (Validate geofeed): the single required `validate` job. Preserve the name.
- `.github/workflows/live-audit.yml` (Live geofeed checks): audit on PRs; publication and reporting only on trusted main events.
  Keep `publisher-context` independent of `live`, with no actions, checkout,
  token inputs or permission grants. Require exact context success before
  `publish-issue` starts. Keep notifications for genuine main audit failures.
- `.github/workflows/python-maintenance.yml` (Python maintenance): weekly or manual interpreter check, independent of geofeed results.
- `docs/adr/0003-issue-reconciliation.md`: reporting decisions, failure handling and race limits.
- [Evidence contract](docs/evidence-contract.md) and [ADR 0012](docs/adr/0012-evidence-integrity.md): timing and scope. [ADR 0021](docs/adr/0021-execution-receipts.md) defines v4 recovery. [ADR 0009](docs/adr/0009-execution-evidence.md) retains the execution decision table. [ADR 0010](docs/adr/0010-workflow-contracts.md): offline workflow contracts.
- `docs/adr/0002-independent-validation-and-publication.md`: current design, trust boundaries and accepted limitations.
- `PLANS.md`: current implementation state, verification and next action.

## Operational Invariants

- Preserve postal strings, including leading zeroes, and all intentionally blank location fields.
- `122.99.126.0/23,,,,` and `2400:7060::/44,,,,` intentionally specify no fixed geography. Never replace them with administrative, HQ or guessed locations without approval.
- Preserve `122.99.127.0/24,SG,SG-05,Singapore,627753` and `2400:7060:1::/48,SG,SG-05,Singapore,627753` unless explicitly approved to change them.
- Preserve intentional nesting; an aggregate and its more-specific are not duplicate prefixes. Do not fill explicit blanks from the covering row or flatten the feed.
- Canonically identical prefixes are duplicates, even when their textual IPv6 representations differ.
- Geographic data need not be live in BGP. Owned space may be dormant or leased to another ASN.
- Third-party space requires authorisation within the actual leased range. Geographic more-specifics inside it need not be separately route-authorised; never extend approval to a parent or sibling outside the authorised range.
- Actual AS149794-originated routes are checked at their real prefix lengths. Keep RIPEstat `bgp-state`; do not substitute `announced-prefixes`.
- Honour explicit prefix-scoped delegations and the most-specific applicable registry reference. Do not silently treat any unexpected feed as an approved delegation.
- Own publication uses CRLF; independently published LF feeds remain interoperable with a warning. Byte comparison never normalises content.
- No secrets, credentials, cookies, private keys, contact dumps, internal-only data, host paths or session material belong in the repository or reports.

## Validation Boundaries

Check the [candidate and policy together](docs/evidence-contract.md#candidate-admission)
in both offline commands and before either live operation. Count
canonical prefixes, not addresses. Test exact equality, both directions
of containment and disjoint ranges. Keep historical and fetched inputs
outside this local rule. A successful admission is not registry proof.
For `candidate-scope-limit`, count the distinct union before testing
containment. For `candidate-delegation-conflict`, compare the row with
each individual delegation, not their collapsed address coverage.

After pinned tools are installed, `validate` runs offline. External audits are separate and non-blocking; never restore the dependency requiring proposed rows to exist in production before merge.

A live audit checks discovered authority, selected feeds and observed routes. Publication verification checks managed feeds against accepted raw bytes, allowing up to two hours for convergence. Delegated publications are not byte-compared with this repository. Superseded runs cannot replace newer findings.

Missing evidence is not a pass. Report warnings, failures, incomplete checks and supersession distinctly. A valid empty BGP response warns and records RPKI not evaluated. Owned space lacking all applicable geofeed references warns as undiscoverable; do not invent a URL.

Findings do not prove execution. Check the v4 stage state, reason and distinct expected, attempted and evaluated work. A warning cannot justify missing work. Corroborate RPKI against distinct observed prefixes, feeds against selected URLs and publication against managed URLs after rediscovery. Never count retries or paths as additional completed work. Verify skips against the [decision table](docs/adr/0009-execution-evidence.md#decision-table).

Geographic truth remains operator-reviewed. Code membership and successful publication do not prove physical location. Signed-geofeed authentication and complete global BGP visibility are not provided.

## Troubleshooting and Scope

For a captured JSON line run `./geofeed inspect-evidence PATH`.
Inspect the recorded outcome even if decoding succeeds. Compare prefix
indices with the canonical union from the event commit, not file order.
Check partition boundaries, group membership, dispositions and origin
commitments against the [receipt format](docs/evidence-contract.md#execution-receipts).
Only compare group numbers within one report. The inspector does not
authenticate a run, check the Git policy or establish recovery.
Do not publish raw input or private URL identifiers when diagnosing
a mismatch. Update both live commands and both receivers together.

For [authority recovery](docs/adr/0015-authority-scope.md), check the
event commit's CSV and policy, not a later main or an assumed row count.
Compare each completed authority scope with the distinct canonical union
of feed and delegated prefixes. Matching reports can both be wrong.
Preserve valid sibling diagnostics. Locate I/O failures at the failing
operation; only transport construction is a transport setup failure.

Check [policy obligations](docs/adr/0018-policy-obligations.md) before
trusting discovery counts. With no delegations, every selected URL must be managed.
Test aggregate and child partitions separately. Neither receiver may
use a count-only fallback, even if both reports agree.

For [producer finalisation](docs/evidence-contract.md#producer-finalisation),
test the final stdout line and exit together. Never infer a verdict
from a draft. Swap two work identities without changing totals, repeat
after rediscovery and check both limits: 100 findings and 32,703
characters before stamping. Inspect the stamped line separately. Preserve
supported failures; do not expose private work IDs in diagnostics.
Check that neither a collector nor a draft can relabel completed work.
Also copy the public evidence from a passing draft into an unplanned
draft for another revision, without changing either identity. Check
that this cannot issue passing receipts. Retain a value-copy control.
Change a network through one snapshot and finalise a separate
snapshot from the same collector. Only the changed draft should lose
receipts. Compare one warning with 101 copies and 101 distinct rows.
For interrupted registration, pair a denial with selection notes on
one and two addresses, with and without the receipt projection.
Insert an unrecorded timeout and a valid input advisory together.
Only the advisory should survive, with no recovery. Without trusted
policy, permute anonymous receipts: an owned miss and a selection
cannot both fit one /32. Keep the /31 control and an unrelated claim.
With two evaluations and one named failure, substitute the singleton
digest for both commitments. Keep the true two-route digest as a
control. A mismatch with a partial list alone proves no exclusion.

For a managed mismatch, inspect the publication discovery generation.
Retain supported observations but require a refreshed evaluation for
a conclusive failure. Test both generations with and without a pending
guard. A guard is not a replacement sweep. Check the stage summary
and the observed detail separately in the simulated issue.
Repeat with an unfinished currency or publication stage. Exit 2
does not corroborate the final sweep, even after rediscovery.

For a [receiver change](docs/evidence-contract.md#receiver-assessment),
compare the raw child line, stamped output, log, issue text and
simulated write separately. Test missing policy, a wrong attempt
and a revision change just before the write. Repeat with one
disputed detail and one independently supported failure. Keep the
adapter and publisher independent; do not reassess while rendering.

For [recognised findings](docs/evidence-contract.md#recognised-diagnostics),
trace the return or exception to its actual reporting operation.
Check transformed codes, severity, subject and group eligibility.
Mutate the label on otherwise valid evidence in each mode and both
together. Verify the simulated issue state, not just the decoder.
For [interruption evidence](docs/evidence-contract.md#one-operation-one-interruption),
distinguish repeated descriptions of one lookup from separate queries.
Check the covering lease once per query even across multiple cells.
For binding and media-type notes, compare completed and interrupted
queries with no committed selection. At the search limit, check
which supported siblings remain visible in both issue and log.

For [terminal claims](docs/evidence-contract.md#terminal-diagnostic-compatibility)
trace where the operation returns. Verify that simultaneous diagnoses
fit the same run: one input stop, enough independent registration
cells, and a distinct eligible failed URL group per terminal failure.
Test a shared URL, an unrelated failed sibling and an interrupted
diagnostic parse after a proven byte mismatch.

For a typed APNIC query, distinguish an explicit no-entry reply
from missing object keys or a blank source. A less-specific IRR
route cannot cure a NotFound observation contradicted by a covering
VRP. Check the evidence for every route considered for fallback.

Check [route findings](docs/evidence-contract.md#route-diagnostic-consistency)
by canonical route within one audit, before retention and at each
receiver. Test contradictory and compatible pairs with an unaffected
sibling. Verify issue text and the mock write count, not just the exit.
Never infer a shared route from two redacted labels.
When checking RPKI progress, substitute a foreign route in an
equal-sized plan before its first attempt, during a timeout and
after evaluation. Compare counts, retained siblings and receipts
with an interrupted exact plan. Matching observation and result
counts alone cannot verify the intervening attempts.
Exercise rejected attempts before and after freezing partial work.
Separate a stage deadline from an unbound lookup stop. Check that
the missing-evidence marker reflects surviving diagnoses.
Compare direct and batched results, including conflicts after a
partial finish. Run the independent diagnostic inventory through
both APIs; keep a valid unknown extension as a control.
An unverified finding does not free a proven work slot. Inspect
both commitments before charging interruptions, then compare **which**
details survived. Check raw workflow outputs separately from the
adapter's log and never quote disputed claims as established facts.

For [revision checkpoints](docs/adr/0021-execution-receipts.md#revision-checkpoints),
compare the final sweep with the correct discovery generation. A
successful earlier sweep cannot supply later guards or bodies. A
confirmed obsolete revision must still stop issue handling if the
child fails to return a valid report.

For [polling](docs/adr/0022-publication-scheduling.md), trace the
monotonic times of each guard, sweep start, fetch and final reply.
Distinguish a delayed guard from an interrupted replacement. Recheck
both optional guard cutoffs and short windows with synthetic clocks.
Test the scheduler and the actual parent/child handoff separately.

For [publication](docs/adr/0016-publication-integrity.md), check both Git
blobs. A policy-only change can block verification even with identical
CSV data. Distinguish missing accepted bytes from confirmed drift. An
unexpected 304 is incomplete, never a match. Check early download
deadlines separately from revision confirmation and the outer deadline.
For any 5xx issue mutation inspect read-back before taking further action.

For `issue-selection-changed`, inspect the marked bot issue and the
latest trusted workflow. The proposed write was stopped; do not
reapply an old issue body. A changed run can supersede another on
the same SHA. See [publisher checks](docs/adr/0003-issue-reconciliation.md).

See [ADR 0017](docs/adr/0017-final-evidence-and-http.md) for late
downloads, registry conflicts and HTTP delays. Check equal-range
timestamps before comparing URLs; absence and ambiguity differ.
Check the exact legacy `Geofeed ` marker. Diagnose the final HTTP
response, not interim headers. Do not bypass a target's retry delay
or spend the final revision reserve fetching bytes.

For [HTTP delays](docs/adr/0019-http-retry-semantics.md), distinguish
redirects from transient failures, the wall time at receipt from elapsed
time, and the selected URL from each hop. Exercise all five supported
redirects with a fake clock. Keep HTTP date and delay parsing in
`networking/protocol.py`. Never extend a deadline to satisfy a server
or apply the public redirect policy to GitHub.

For input or resource errors, see [ADR 0013](docs/adr/0013-error-boundaries.md).
Check file type before content. For discovery, count distinct candidate and
delegation prefixes before diagnosing the scope limit. A malformed redirect
is missing evidence, not proof of a byte mismatch. Do not relax URL policy.

1. Validate the local file and policy, then run offline tests. Separate mandatory format errors from interoperability warnings. Preserve data while correcting confirmed errors.
2. Inspect full APNIC range coverage, registration identity and applicable ancestor/child references. Distinguish missing RDAP links from malformed evidence (`malformed-rdap-network`); never use WHOIS to bypass the latter. Missing or contradictory identity is inconclusive. Do not infer ownership from BGP origin or a maintainer name alone.
   For mixed registrations, compare both address-order permutations
   in [discovery tests](tests/unit/test_registry.py). A cached lease
   check cannot classify an adjacent owned range.
3. Inspect the selected publication outcome. An overridden parent must not substitute for a failed child feed. Report absent, unsafe, conflicting or unavailable references without bypassing them.
4. For third-party data, inspect the supporting authorised routing block and containment. A ROA length restriction on a hypothetical geographic more-specific is not itself a failed real route.
5. Check RIPEstat timestamps, terminal origins and each actual route against the [routing evidence table](docs/adr/0002-independent-validation-and-publication.md#clarification-corroborating-route-evidence). Never combine the ASN of one payload with the maximum length of another. Inspect both findings for a mixed case. Contradictory evidence is incomplete, not NotFound. Do not change ROAs or routing to make checks pass.
6. For publication, inspect the currency stage first. For `operation=main-ref` in the live step check the event, ref, status, attempt and throttle class. Check token placement and read permission without printing the environment. Unavailable currency is not a byte mismatch. For a current revision, inspect cache evidence and respect the convergence deadline. Do not rewrite URLs, auto-publish a candidate or roll back.
7. Inspect both v4 reports. Reject missing receipts, v3 and mixed versions for recovery. Check mode, revision, work counts, skip reasons, findings and exit status together. For routing, compare snapshot time to evaluation time, then compare evaluation time to this run attempt. Check path counts against RIPEstat snapshot rows and RPKI work against distinct observed origins. Check authority against the event's feed and delegation union, not routing or CSV row counts. Both forwarded reports must match the publisher's run ID and attempt. If a partial rerun reuses old outputs, rerun the full workflow with approval. Only two current passes permit recovery. Never copy raw contact records, credentials, private addresses or unchecked remote text into public diagnostics.
8. If `publish-issue` fails, check the separate `live` result. Use the operation, status, attempt and throttle classification to distinguish permissions, throttling and missing evidence. Inspect open and closed bot issues for the exact first-line marker. LF and CRLF are equivalent in issue text only. Follow [ADR 0003](docs/adr/0003-issue-reconciliation.md#consequences); never replay a write blindly.

Report the failing stage, safe evidence, checks not reached and next action in PLANS.md. Do not weaken security limits, enable ambient credentials/proxies, bypass protections or reinterpret an unavailable lookup as NotFound.

## External Actions

Implementation permission does not automatically authorise committing, pushing, changing repository protections, creating issues, activating workflows or modifying network/RIR/RPKI state. Confirm the approved scope before those actions.

PR jobs remain unprivileged. Only trusted main/scheduled/manual reporting may receive issue-write permission. Test issue lifecycle and publication retries with fake transports/clocks; never use internal services as security test targets.

## Validation Entry Points

Use the [local setup](README.md#local-validation) from the repository root. Use Git and the exact final CPython release from [.python-version](.python-version). Never invoke individual modules in place of the launcher.

```bash
./geofeed bootstrap
./geofeed validate
./geofeed compare --base-revision="$(git rev-parse HEAD)"
./geofeed check
```

Skip bootstrap if already provisioned. Comparison uses the working candidate and a full local commit ID or `--base PATH`. A missing, obsolete or invalid baseline is advisory: inspect the Git diff manually. A bad candidate or policy still fails. See [ADR 0007](docs/adr/0007-independent-comparison.md).

Only with approval for read-only external checks. These commands do
not authorise issue writes:

```bash
./geofeed audit --asn 149794
./geofeed verify-publication --repository daryll-swer/ip-geofeed --revision "$(git rev-parse HEAD)"
./geofeed check-runtime
```

Publication requires both local CSV and policy bytes to match the same accepted main commit, even with override paths. See [ADR 0016](docs/adr/0016-publication-integrity.md). Local verification stays anonymous. Only the trusted main `ci-live` step receives `GH_REF_TOKEN`; never pass it to PRs, child commands, Git or feed fetches. Only the separate publisher receives `GH_ISSUE_TOKEN` and runs `./geofeed reconcile-issue --apply`. Never fall back to anonymous CI publication.

For structured reports, exit codes are 0 for pass/warning, 1 for failure, 2 for incomplete and 3 for superseded. Inspect stages and findings too. `audit` and `verify-publication` each produce one JSON line on stdout; diagnostics belong on stderr. Argument and runtime errors can occur before a report exists. Never reuse a previous report or redirect output over input files. Migrate or roll back producer, workflow adapter and publisher together.

For publication, parse both working files first when readable. If one is unreadable, still compare the other against its accepted Git blob. Proven drift or a malformed policy concludes input failure (exit 1); an unavailable sibling does not reverse that decision. Missing data alone is incomplete (exit 2). Outside this input decision, missing mandatory evidence still makes the overall report incomplete; retain supported failures. Neither condition changes advisory comparison behaviour. See [ADR 0008](docs/adr/0008-live-reports.md) for evidence and issue-closure rules.

## Engineering checks

For each new stage, skip, finding, policy relationship, path or wire
field, record its trusted inputs, exact scope, attempts, conclusive
evaluations, permitted skips, interruptions, receiver checks, handling
of contradictions, independent counterexamples and remaining blind spots.
Test actual issue decisions, not just rendered text.

Change legitimate skips, producer and consumer validation,
the evidence matrix and independent negative tests together. Include
correlated omissions in both modes and equal-sized substitutions in the
producer. Keep recovery independent of rendered text and never import
geography data into the site-free publisher.

Start with the [cross-layer checks](docs/evidence-contract.md#cross-layer-checks).
Trace each new diagnostic back to its actual source, including parser
prefixes and exceptions. Update the independent [rule table](tests/reference/diagnostics.py)
from the requirement, never by copying the receiver's answer. Test an
allowed case, a forbidden placement and a plausible context with the
required work missing. For a changed guard, verify that a test reaches
it and fails for the intended reason when the guard is disabled.

Read [ADR 0014](docs/adr/0014-verification-strategy.md) before changing
the runner, coverage or architecture inventory. Use the shared strict
walker for Python sources. A failed traversal is not an empty subtree.
Inspect reported cache entries: bytecode is ignored but Python source
and symlinks inside a cache are errors. Do not delete a cache blindly.

Preserve structured input codes, severity and optional line numbers.
Never parse rendered error text to decide a finding. Strict mypy includes
`disallow_any_explicit`, `disallow_any_unimported` and `disallow_any_decorated`.
For an advisory comparison, use the pinned tool on a consistent inventory:

```bash
.tooling/bin/mypy --strict --no-incremental --cache-dir=.tooling/mypy-review --disallow-any-expr src tools tests
```

Group diagnostics by their reported file, not by the command's target:
mypy can also analyse imported modules. Do not treat counts as bug counts.

- Before material changes, define the expected result for valid, invalid, missing, contradictory and boundary inputs. Identify what must not happen on failure.
- Reproduce defects with failing offline tests first. For each critical guarantee, introduce a controlled counterexample and check that the intended guard rejects it. Keep a valid control so unconditional rejection cannot pass.
- Test both sides of a handoff independently. For reports, include inconsistent JSON and exit status, not just producer-generated successes. Assert that rejected evidence cannot cause recovery or an unintended write.
- For any change to evidence, execution states, observations, findings, limits, validation or recovery, identify every producer, consumer and trust boundary. Update the [matrix](docs/evidence-contract.md), typed representation, completion rules, legitimate skips, consumer checks, [independent negative cases](tests/properties/test_completeness.py), boundary and recovery tests together. Demonstrate that removing the relevant guard fails a regression and that a valid control passes.
- For publication changes, exercise the parent and child together. Check loss of initial, per-URL and final confirmation. Repeated successful lookups cannot replace a missing final check. Test cancellation and credential isolation with synthetic values only.
- Compare discovered test IDs with the baseline. Each selected suite must execute at least one method. Check setup, teardown and cleanup failures as well as test bodies. Keep network and credential fixtures synthetic.
- For moved tests record the identity mapping. Extend independent
  properties with each new execution path. Reproduce and minimise
  generated failures; retain a named case and a valid control.
  Keep Hypothesis development-only and all caches under `.tooling/`.
- Prefer existing language and library facilities. Justify bespoke checks with a concrete failure a simpler alternative misses. Do not introduce a second runner or change enforcement just to improve a metric.
- Before deployment, obtain independent review of architecture, security and correctness. Confirm a fresh reader can recover the decision, evidence, approval boundaries and next action from the repository.

## Maintenance

Read the **Python maintenance** job summary as well as its conclusion. A newer stable release warns with exit 0; unavailable or inconsistent release evidence is incomplete. Neither is a geofeed finding.

Use `./geofeed test` for all suites or select one or more of `unit`, `properties`, `integration` and `contracts`. Run `./geofeed check` before submission. This adds pinned Ruff lint and format checks, strict mypy over production, tooling and tests, actionlint and a limited pattern scan. It does not replace `./geofeed validate`, reviewing the staged diff or checking for sensitive data manually.

Keep `-I -B -bb -X dev -X warn_default_encoding -W error` on project Python entry points, plus `-S` for the CI parent, publisher and release discovery. The audit and publication children still need site packages. Do not suppress warnings or reduce coverage floors to get a pass. See [ADR 0005](docs/adr/0005-strict-verification.md).

Leave interpreter optimisation off. Both `-O` and `-OO` strip assertions
and fail the runtime check. The candidate supplies the verifier: review
the harness and test inventory independently of its green status.

Both `test` and `check` require a Git checkout. For discovery failures, compare `git ls-files -- tests` with the working tree. Check regular package initialisers, suite placement, unique case IDs and import errors. Review deleted methods and staged removals against the previous revision. Keep fixtures offline. Do not add the checkout root to `sys.path`, follow a symlink to find tests or use a custom `load_tests` hook to replace cases.

If coverage cannot compile a source, inspect the reported file and line when available. Inspect the separate quality and pattern-scan results too. Review logs before sharing: third-party diagnostics may include source. If workflow contracts fail, review every step, its execution conditions and permissions against [ADR 0005](docs/adr/0005-strict-verification.md#verification-failure-modes). Never accept changed expectations just because the YAML is valid.

On release drift, verify the final CPython version on Python.org, runner availability and compatible wheels. Update `.python-version` in a reviewed PR. Review Ruff's language target on minor upgrades. Refresh affected hashes from upstream, test clean setup on supported platforms and check the merged workflows. Bootstrap requires a new `.tooling/` path to prevent writes through stale environment files. Do not float the pin, auto-upgrade or classify missing release data as a geofeed fault.

When changing workflows, review the [semantic contracts](docs/adr/0010-workflow-contracts.md), permissions and token delivery. Preserve immutable action revisions, disabled persisted checkout credentials, isolated job outputs and the trusted publisher gate. Review the actual `main` SHA, not just a PR's synthetic merge. Revert through a protected PR if necessary; do not restore temporary write-capable workflows.
