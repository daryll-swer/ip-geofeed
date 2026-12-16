# Balanced geofeed migration: foundations

Active plan: two protected changes from PR #43, a97c5e0. Historical
instructions below to repeat audits or preserve test identities are retired.
Do not publish the separate unfinished positive-input patch.

1. Establish common offline scenarios; correct socket fallback, tooling
   download bounds and offline diagnostics. Preserve the live interface.
2. Replace report reconstruction with two direct checks, offline PRs and
   a fixed #14 writer. Preserve feed bytes, authority and network controls.

Release requires explicit authority and protected CI. Verify the deployed
tree, both checks, APNIC, RPKI, endpoint bytes and issue state after each
authorised merge. Use a protected revert for rollback. Bound review to
design and final verification, one targeted recheck per review. Stop on
material gaps. No production changes authorised by this record.

Local evidence: 901 tests passed, 94.1% statement coverage, Ruff, strict
mypy, actionlint, limited pattern scan, validation and comparison passed.
The protected design review identified stale writes, execution scope and
credential boundaries to verify at cutover. Foundations submission only:
verify hosted CI and the tested tree against this candidate. Merge and
production checks remain pending separate authority.
The original checkout with six uncommitted files is separate.

## Archived status before simplification

# Geofeed maintenance state

Read [AGENTS.md](AGENTS.md), [architecture](ARCHITECTURE.md) and the applicable ADR before editing. Recheck the actual checkout, protection and current workflow results; recorded observations are not live health.

## Semantic consistency

**Earlier baseline:** [#40](https://github.com/daryll-swer/ip-geofeed/pull/40#issuecomment-7755368577)
at `a6c6528`, tree `d9eb5f3`. PR and production validation passed
836 tests each. Nine authority queries, seven valid observed routes,
one matching publication and no issue mutation.

### Downstream obligations

[PR 42 verified](https://github.com/daryll-swer/ip-geofeed/pull/42#issuecomment-7758625318)
on `77e9559`, tree `1a3b9c2`. Both workflows passed. 865 tests, nine
authority queries, seven RPKI-valid observations and one matching
managed publication. No issue change.

The post-merge audits found partial authority and wrong-role URLs
could still produce inconsistent diagnostic counts in direct collector
use. The collector checks the plan at admission; the finaliser bounds
contributions independently. A readable sibling can prove publication
drift even when the other file is unavailable. The schedule oracle
now rejects an omitted refreshed read before the guard cutoff, or
before the body cutoff if a guard has already started. A finish
requests assessment, not a successful comparison. These trace checks
model one URL, ready discovery, successful reads and advancing waits;
they do not model all live interruptions.

Candidate: [fix/derive-downstream-obligations](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Afix%2Fderive-downstream-obligations).
Base `77e9559cb4db5d3f9c5fdbee4e487776eab44fd2`. SHA-256 of
`git diff --no-ext-diff --no-textconv --full-index 77e9559 HEAD -- src tools tests`
(omit HEAD before commit): `6ec6e1a9fa1a2423453a004e15e3486c0b4c2d554c3cef7c9e12e2cc96c4d5c1`.
Eighteen new tests and an extended schedule test detected 33 isolated
guard removals. Check collector ordering, exact integer counts and
policy parse precedence. Check all registration witnesses even for
shared URLs and empty managed sets. Unsupported publication labels
must not erase supported comparisons. Equal later discovery cannot
legitimise earlier work. Withdrawing evidence must not reopen a
superseded collector. Distinguish rejected scoped plans and skips
from retired work. Only non-empty, unstarted plans qualify. Check the
trusted parent stop with a real stamped report and reject partial
input, premature skips and unfinished parent snapshots. No feed,
workflow, permission, dependency or schema changes. Two existing fixtures now model the intended currency boundary.
Positive controls passed. Find the added methods with
`git diff -U0 77e9559 HEAD -- tests` (omit HEAD before commit), plus
`test_oracle_rejects_missing_final_stale_sweep_and_work_after_terminal`.
See the [contract](docs/evidence-contract.md)
and [ADR 0016](docs/adr/0016-publication-integrity.md).

Run `./geofeed check`, validate and compare. Require fresh independent
review, then check the PR for exact head, tested tree, full diff digest
and hosted results. Verify both production workflows, reports and issue
state on the accepted revision before proceeding. Repeat both audits on
that SHA. Tooling hardening is separate and remains outstanding.

### Work boundary follow-up (historical)

[PR 41 production evidence](https://github.com/daryll-swer/ip-geofeed/pull/41#issuecomment-7757933928):
`50b11fc`, tree `5aaed85`, 848 tests. The workflow-run read failed its
address check on attempt 1. The complete second attempt passed with
fresh reports and no issue change. The original resolver cause is unknown.

Candidate: [fix/corroborate-work-boundaries](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Afix%2Fcorroborate-work-boundaries).
Base `50b11fc49c6ddd2e1e318f2e9f436d2cdedda6c9`. SHA-256 of
`git diff --no-ext-diff --no-textconv --full-index 50b11fc HEAD -- src tools tests`
(omit HEAD before commit): `990c027000d17ea1ba24438c9cbcda6c25786295328885f75ac1d69e579e7f2a`.

This digest excludes Markdown. Use the branch search above to locate
the PR once opened. Its description must record the exact head, tree and separate
full diff digest (same command without `-- src tools tests`). These
identifiers cannot be embedded in the commit that defines them.

Seventeen new regressions pass on CPython 3.15.3. Identify them with
`git diff -U0 50b11fc HEAD -- tests` (added `def test_` lines; omit
`HEAD` before commit) and run
them with the full suite below. All 21 in-memory guard changes were
detected by these tests in an isolated local check. Guard authority
admission, publication commitment and historical work at supersession.
Allocate diagnostic conflicts jointly only where claims compete.
Preserve authenticated retry constraints, reject orphan WHOIS
continuations and bind each RPKI cache to one ASN. Check regular
workflow inputs and count executable statements sharing docstring
lines. GitHub cooldown handling changes; address and routing policy,
data, workflows and dependencies do not.

Run `./geofeed check` and require independent protected review of the
exact candidate before merge. Use the linked PR for hosted results,
tested tree and deployment evidence. Verify both Validate geofeed and
Live geofeed checks before another release. Repeat the independent
requirements and adversarial audits on the same accepted SHA; the
previous audits identified the cases above.
Avoid rerunning stale revisions: main live jobs share a cancellation group.

### Lifecycle follow-up (historical)

Candidate: [fix/verified-obligation-lifecycle](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Afix%2Fverified-obligation-lifecycle).
Base `a6c6528d673f7bea08b9999fd8798b4e70b88b1d`. SHA-256 of
`git diff --no-ext-diff --no-textconv --full-index a6c6528 HEAD -- src tools tests`
on the candidate commit (use the working tree instead of HEAD before
commit): `17f966685407c76146b510f31167fc050b321466ced7266471409d3c08e0c35e`.
Run `./geofeed check` to include these tests in the full gate.

Twelve focused regressions pass on CPython 3.15.3:
[readmission and supersession](tests/unit/test_reports.py),
[currency replacement](tests/properties/test_receipt_consistency.py),
[mismatch attribution](tests/properties/test_terminal_findings.py),
[response cooldowns](tests/unit/test_protocol_edges.py) and
[scan errors](tests/unit/test_runtime.py). No changes to feed data,
workflows, dependencies or network policy.

This candidate was released in PR 41. See the production evidence above.

### Publisher context

The [independent gate](docs/adr/0010-workflow-contracts.md#publisher-context)
and publisher skipped PR execution. On main, the gate logged metadata
read only and passed before the publisher started. Both reports matched
the publisher inputs. Synthetic shell tests accepted three exact
contexts and rejected 137 others. No live failure was induced.

### Detached evidence ownership

Reproduced offline on the [previous release](https://github.com/daryll-swer/ip-geofeed/pull/38#issuecomment-7751302943):

- Two snapshots shared mutable IP networks. Changing one invalidated
  an untouched sibling, not an already finalised report.
- Repeating one advisory 101 times in a detached draft consumed the
  finding limit and changed warning to incomplete.
- A pending single-address query admitted both a denial and a
  selection note. Qualification silently preferred the denial.
  Neither claim is independently preferable.

The candidate detaches network values, counts distinct public
findings after checking contributors and disputes incompatible claims
on interrupted queries. In isolated tests, disabling those guards
broke four snapshot cases, one retention case and 140 registration
cases respectively. All controls passed with the guards enabled.
The initial local checkpoint retained all 774 baseline tests and
added thirteen regressions. The workflow integration adds the new
gate contract from #39 and a further regression for partial scope changes.

Review caught two intermediate defects. A draft with an address
outside its network family could raise before preserving supersession.
Also, a spare address on an unrelated hidden query could hide a
conflict on the only pending query. Check capacity and eligibility
on the same assignment. Preserve unrelated findings and test a
two-address control as well as the singleton rejection.
Do not restore withdrawn attempts when an unrelated network value is
invalid. Distinguish leased and owned misses when charging IRR evidence.
Exhaustion must not hide an independently supported named denial.
Restoring a supersession decision cannot restore withdrawn work.
Never normalise a malformed address into a matching attempt. For a
warning, IRR support requires a managed selection even when the
receipt cannot be bound to a prefix. Confirm that removing work
and its contributor record together cannot revive an unsupported
finding. Retain a collision only with surviving evidence on both sides.

The follow-up candidate isolates collectors and tracks resets before
replanning, checks original and surviving contributors, and counts
only common attempts and unique matching results. It rejects invented
timeouts. Only validated input advisories can add new information.
Account for hidden registration selections, lease and interruption
constraints together. Reserve pending attempts used by coherent named
queries before checking overlapping conflicts. Charge each proposed
assignment against the same eligible queries and address capacity.

Verification against `4ad1b95`: all 775 baseline identities retained.
The 826-test checkpoint passed the strict offline gate. Review exposed
a pending-slot reservation error, invalidation of input-refusal skips
and unsupported publication after loss of a currency attempt.
The next gate passed 829 tests. Review then tightened the receiver's
unavailable-BGP prerequisite, reset handling, damaged network fallback
and address capacity before reserving pending slots. The revised
producer and receiver controls passed 157 focused tests. The 64-way
route matrix varies original stage, private work and supplied counts.
Independent checks include 216 registration assignments, all orderings
of a three-way /32 contradiction, and actual handoff with simulated
writes for two 32,695-character reports. Search may withhold valid
detail at its effort limits. No live issue experiment.

The 832-test checkpoint passed before the final review changes.
A delayed stop must exclude ordinary publication verdicts. A malformed
caller-held network key now withholds unbound work; a damaged cached
broadcast bound alone cannot erase a supported comparison. The overflow
fixture now records the cells selecting its URLs. All 158 focused
producer and handoff cases passed after these changes.

The 833-test gate passed at 93.8% production statement coverage.
Review then reproduced a missing broadcast cache raising during
attribution and a damaged witness hiding an independently recorded
comparison. Both now have regression coverage. All 159 focused cases
passed. A two-address named query with one hidden singleton retained
the named claims in all 24 permutations. Stop counts refer to input
and currency, not withdrawn URL work. Preserve structural rejection
when an observation is removed from an otherwise completed BGP lookup.

The 834-test checkpoint passed. Further review reproduced three
cases: a receipt marker substituted for a BGP interruption, a scope
mismatch justified skipping all feeds, and a superseded sweep kept
its URL plan across reset. Reject the unsupported skips and abandon
the reset sweep. All 161 focused tests passed. The widened named
query is now also a permanent positive control.

The 836-test offline gate passed with 93.9% production statement
coverage. All 24 isolated guard mutations were detected. Protected
review and the adapter handoff confirmed that a zero-evaluation
mismatch is disputed, not forwarded as a supported observation.

[Accepted policy](docs/adr/0021-execution-receipts.md#clarification-publication-failures):
retain a separately proven mismatch without receipts if only
registration cells are lost. If a required authority query or revision
check is missing, report incomplete and withhold dependent results.
Neither case permits issue closure.

Deployment verified on [#40](https://github.com/daryll-swer/ip-geofeed/pull/40#issuecomment-7755368577).
Require hosted validation, read-only audit and skipped PR writer.
Verify both production workflows, actual reports, publication and
reconciliation before two independent audits on one accepted SHA.
Do not treat historical results below as current release evidence.

### Report identity and commitments

The two independent audits exposed different ways that scope could
drift from evidence. Both were reproduced offline on `7a3fcf2`:

- Changing a completed publication collector's revision before taking
  its snapshot moved passing work to the new revision. The adapter
  checks the expected revision. The live caller does not reassign it.
- Both route commitments for a two-route evaluation could match a
  single named failure. Size-filtered probes missed the contradiction.
  The example was a failure report, not an observed false recovery.

The candidate binds the collector and draft identity at construction
and checks known route sets independently of the counts under test.
It preserves supported sibling findings and unknown partial membership.

Publication review: the adapter forwarded a managed mismatch with
only one discovery. The issue displayed the same failure as after a
refresh. The receiver now reports the initial observation as incomplete
without losing the mismatch. A pre-sweep guard is not a sweep start.
In isolation, removing the refresh check broke the six first-discovery
cases. The six refreshed controls still passed.

Review also reproduced two gaps in an intermediate candidate:
copying public evidence into a fresh publication draft could transfer
a pass without changing its identity, and unfinished currency could
leave a refreshed negative labelled conclusive. Require the original
work binding and a conclusive adapter handoff. An initial discovery
lasting 6,600 seconds legitimately led directly to rediscovery in
the simulated two-hour schedule.

Local inventory: 752 existing tests retained, 22 added. In isolation,
none of 160 combinations of copied public fields produced a pass
from empty, warning or superseded work. Both modes retained opaque
work identities. Two IPv4/IPv6 matrices rejected or flagged all 880
observation and 742 evaluation substitutions, with 278 valid controls
per matrix. These are synthetic checks, not live incidents.

Protected release verification is recorded on PR #38. Repeat both
whole-repository audits on one unchanged accepted revision before sign-off.

Baseline: [PR #28](https://github.com/daryll-swer/ip-geofeed/pull/28#issuecomment-7677403161)
at `bbc9268`. Local validation, comparison and strict checks passed:
539 tests, 4,027/4,484 statements. Reproduced offline before editing:
both candidate commands accepted 1,025 prefixes and an explicit row
inside a delegation in both families. The receiver rendered NotFound
alongside either invalidity for one route. Four synthetic undiagnosed
failures gave a passing snapshot but incomplete output. These are
counterexamples, not observed production incidents.

1. Verified [PR #29](https://github.com/daryll-swer/ip-geofeed/pull/29#issuecomment-7722076384)
   at `f0372b5`: joint candidate admission before comparison or requests.
2. Verified [PR #30](https://github.com/daryll-swer/ip-geofeed/pull/30#issuecomment-7722919563)
   at `8d2e043`: compatibility per established route identity.
   Verified [PR #31](https://github.com/daryll-swer/ip-geofeed/pull/31#issuecomment-7724129365) at `16df95f`:
   input stops, URL groups and registration capacity.
3. Verified [PR #32](https://github.com/daryll-swer/ip-geofeed/pull/32#issuecomment-7724971979) at `3ffb4d9`:
   one immutable verdict after receipt and retention checks.
   Verified [PR #33](https://github.com/daryll-swer/ip-geofeed/pull/33#issuecomment-7725177262) at `061364c`:
   classify missing references
   from the current registration cell, not previous lease lookups.
   Verified [PR #34](https://github.com/daryll-swer/ip-geofeed/pull/34#issuecomment-7728502369) at `6f79574`:
   bind recognised diagnostic families to the correct operation,
   severity and subject without closing the v4 extension vocabulary.
4. Verified [PR #35](https://github.com/daryll-swer/ip-geofeed/pull/35#issuecomment-7730829868) at `9ded59b`:
   separate receiver responsibilities without changing accepted cases.
5. [Cross-layer tests](#independent-cross-layer-checks) and documentation
   released in #36. No change to the production implementation.

Admission: independently checked 714 scope cases, 432 input-refusal
variants and the live entry points with forbidden transport. Count the
canonical union before testing containment; never infer bounded scope
from unavailable inputs. See [admission](docs/evidence-contract.md#candidate-admission).

Route findings: 40 of 120 initial replay cases rendered incompatible
claims. None authorised closure. Keep disputed slots reserved, verify
singleton proofs, and do not infer membership from a partial digest.
The [route tests](tests/properties/test_route_findings.py) cover late
batches, redaction, eviction and terminal replays. Independent checks
included 3,192 failure assignments, 392 interruption cases, 80 observed
controls, 240 interruption replays and four targeted guard mutations.

Both releases retained the prior test inventory. Strict checks passed:
549 tests after #29 and 573 after #30 (4,325/4,782 statements; 23
unchanged advisory production Any diagnostics). Each accepted tree
matched protected CI. Both production workflows passed on each SHA:
nine authority prefixes, seven valid observed origins, one matching
publication, both CSV endpoints identical and no issue change. Replayed
1,305 altered cases without recovery per release and 240 route cases on
the #30 merge. See the linked PR evidence for run IDs and tree hashes.

Terminal evidence: reproduced seven incompatible input pairs, 251
impossible URL assignments in 396 cases and excess denials in 140 of
660 registration examples. None demonstrated production recovery.
Check [terminal compatibility](docs/evidence-contract.md#terminal-diagnostic-compatibility)
before presenting claims. Assign warnings and interruptions together,
respect per-reference checks of shared bodies and preserve unrelated
details. Bounded attribution can leave ambiguous details unverified.
Test disconnected groups as well as combinations in one group.

Terminal checks: 603 tests including all 573 prior identities. Strict
checks passed; advisory production Any diagnostics unchanged at 23.
Independent enumeration agreed on 1,704 delegated and 1,440 publication
examples. Eight isolated guard removals failed their intended checks.
Ten /31 replays through both receivers with a simulated writer kept
the two unrelated details in either order under attribution pressure.
These finite cases do not prove every assignment or remote observation.

The #31 tree matched the reviewed candidate. Both workflows passed,
both endpoints matched the blob and publisher handoff was unchanged.
The merged revision passed the independent assignment replays and
rejected recovery on 1,305 altered examples.

On `16df95f`, eight undiagnosed results exposed an early pass despite
incomplete output. Five equal-count swaps admitted unrelated diagnostic
support. Separately, 20 of 160 mirrored IPv4/IPv6 discovery examples
lost an owned warning or attached a spurious leased finding after
visiting a foreign cell. Resolve this in a separate protected fix;
keep lease checks and covering-reference inheritance unchanged.

The same base accepted 68 incorrect severity assignments across
17 CSV errors and limits in both remote parsing paths. Check every
recognised family, including exceptions after a proven mismatch.
Separate the corrective PR from the behaviour-preserving refactor;
do not use a defective baseline as the sole test oracle.

The producer migration includes typed observations. Six malformed
metadata variants previously accompanied a pass that the receiver
rejected. Private fetch ownership must also survive redaction and
deduplication. Test one failed URL with conflicting diagnoses while a
second URL supports one of the same public findings. When a downloaded
body serves multiple ranges, permute the ordinary and delegated labels.

Review probes: removing private qualification survived the initial
wrong-prefix test. A stronger case uses two eligible URLs with the same
public label and attributes the failed URL's result to the successful
one. Test an interruption without a URL separately from a sweep guard.
Inject an encoding error after projection, and reject an unattempted
label without letting a failed registration open the publication gate.
These are defensive controls, not observed production failures.

Local finalisation checks passed: all 603 previous tests plus 16 new
ones, 4,954/5,420 statements, 23 unchanged production advisory Any
diagnostics. Ten targeted guard mutations failed their intended
assertions. Independent checks included 104 synthetic CLI handoffs,
192 stage guards, 24 publication stops and 144 deadline attribution
cases. Both receivers agreed with the previous release across 1,218
wire examples. These checks do not prove remote execution or that
injected contradictory states can occur in a live run.

The accepted #32 tree matched the reviewed candidate. Both production
workflows passed, both reports reached the publisher unchanged and both
endpoints matched the committed data. The re-audit confirmed the above
controls; 1,305 alterations did not authorise recovery.

Cell ownership: the #32 base lost 20 owned warnings in 160 synthetic
audit/publication pairs; 12 also showed an incorrect lease diagnosis.
All 160 now agree through both receivers and the simulated issue
writer, including 32 recovery controls. Repeating with the registrant
supplied only by corroboration also passed. Four-range fixtures went
from 232 disagreements in 1,296 to none. Replacing the ownership check
with the previous cache condition failed 20 regression assertions.
The production impact of these synthetic layouts is unknown.

Strict local checks passed: 621 tests (619 retained), 4,977/5,423
statements, 23 unchanged advisory production Any diagnostics.
The accepted #33 tree matched the reviewed candidate. Both workflows
passed. Both reports matched the publisher handoff, both public CSVs
matched the Git blob and the issue remained unchanged. Rechecked the
registration cases and 1,305 altered examples on the accepted revision.

Recognised diagnostics: on the #33 base, adding
a candidate prefix to the report-wide signature notice still led to a
simulated closure in 54/54 in-scope label variants. Preserve the six
unlabelled controls and reject the six out-of-scope variants. Inspect
severity, operation, public subject and eligibility together. Keep
optional information optional and preserve unknown v4 extension codes.
These synthetic mutations do not show a live closure or missing lookup.

Check joint attribution, not just individual codes. Two competing
transport stops for one ASN, registered prefix, BGP observation, route
or revision guard reached simulated issue text in 21 cases. Spare
addresses could also conceal contradictory covering-lease diagnoses.
Test an independent child and valid IRR support plus a missing reference.
For the shared RPKI cache, test a covering NotFound, a disjoint
NotFound and an observed exact match with interrupted evaluation.

Review found three related defects on intermediate candidates:

- Counting codes instead of distinct attempts allowed denials to
  borrow completed queries. Test several labels across roles and
  require an eligible covering route on the same hidden query.
- Treating a note as proof of selection ignored completed queries
  with no selected feed. Check aggregate evidence when policy is
  missing; preserve earlier notes when a query was interrupted.
- Searching unrelated contributors together lost seven independent
  findings at eight queries. Nine opaque interruptions with only
  one pending slot could also hide 24 independent denials. In the
  anonymous receipt path, 28/56 simulated updates lost independent
  detail. Vary the attempted and pending bounds separately and force
  exhaustion. Check log and issue contents, not just status.
  Mixing named and opaque interruptions reproduced a further 38/54
  losses per mode. Test for a spare eligible receipt before searching,
  then substitute a clean completion: it cannot support a denial.
  On the policy-bound path, 16/24 conflicting report pairs also
  lost interruptions from separate delegated queries. Compare with
  compatible lease answers and retain the unrelated details.
  With receipts removed, varying the attempt count reproduced 48
  losses in 144 paired handoffs. Occupied queries can still support
  compatible details. A forced zero search budget should not erase
  evidence already established by these bounds.

When the receipt count differed from trusted scope, a simulated
update could show both a managed denial and a delegated miss from
disjoint ranges with just one eligible failure. The publisher still
blocked recovery. Test simultaneous query and receipt eligibility
in both mismatch directions; compare a query spanning both classes,
two supporting receipts and an unrelated finding.
Adding one unattempted receipt to a case with competing lease
answers reproduced 14/24 further losses on an intermediate
candidate. Test that independent interruptions still survive. A
feasible group already establishes feasibility for all its subsets.

Recognised diagnostics: local checks for #34:
- Both validation commands succeeded; strict checks passed 676 tests
  (621 retained), 5791/6243 statements. Production advisory diagnostics
  remained at 23. No workflow, data, policy or dependency changes.
- Repeated 3,825 named/hidden combinations, 264 search-limit cases,
  234 missing-policy assignments and 5,010 small hidden-query
  cases. Checked all non-empty subsets of eight opaque diagnoses
  on small receiptless scopes (62,475 comparisons), 144 paired
  handoffs with varying attempts and 146,475 small URL-group
  assignments. Reversed order and checked the retained details,
  not just the outcome. Disabled 61 guards in isolated experiments;
  each failed its targeted check with a passing unmodified control.
- With mismatched query and receipt counts, an independent model
  agreed on 5,417/5,420 cases. The other three withheld details
  as unverified at the search limit. None admitted unsupported detail.
  A separate in-memory experiment with a larger budget matched
  all 115 cases containing all 13 claims. Keep production limits:
  these finite comparisons are not a proof for all reports.
- Checked 9,935 small conflict patterns and 49,675 limited searches.
  In the 16-interruption control with an extra unattempted receipt,
  the search used 15 subsets and 86 placements, down from 256 and
  2,246. All 48 paired handoffs preserved independent details.
  In 2,880 helper-level comparisons, excluding covered work at the
  cutoff removed 30 unnecessary deferrals with no extra probes.

The accepted #34 tree matched the reviewed and tested candidate.
Both push workflows passed; both v4 reports matched the publisher
handoff. Both public CSV endpoints matched the Git blob and the
issue stayed unchanged. Replayed the evidence on the accepted SHA.

Receiver assessment: before the split, a simulated warning pair
rebuilt the selection index eight times and checked terminal claims
four times in one publisher update. Now each runs twice, once per
report. Reproduce with the [receiver tests](tests/properties/test_model_recovery.py).
Both receivers still check their own inputs. A different scope on
the adapter's error path can change diagnostics but not authorise
forwarding. The privileged publisher no longer imports the finaliser.

Compared with the same #34 reports and mutations, 3,746 paired
cases matched for adapter acceptance, diagnostics, recovery, issue
text and simulated actions. Another 324 scope, time and binding
cases matched, including loss of currency before mutation. Checked
72 adapter scope cases: 12 valid controls and 60 rejections without
output, 40 of which saw changed inputs for diagnostics. All ten
isolated guard mutations failed the intended assertions with
passing controls. This tests finite inputs, not universal equivalence.

Validation, comparison and strict local checks passed on the frozen
candidate: 680 tests (676 retained), 5,856/6,310 statements. Production
advisory diagnostics remained at 23. Reviewed the independent import
graph, the changed-context refusal path and the restored ownership
check. Repeated the mixed-scope cases with the same three conservative
deferrals. No workflow, data, policy or dependency changes.

### Publication recovery

The reviewed tree matched the protected PR and accepted tree.
PR validation and read-only audit passed; the PR writer was skipped.
The [push validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49501381892)
passed all 680 tests. Both public CSV endpoints matched Git.

[Production attempt 1](https://github.com/daryll-swer/ip-geofeed/actions/runs/49501381994/attempts/1)
passed the audit (9 authority queries, 7 observed routes, 7 RPKI
evaluations). Publication stopped at the initial revision check:
`non-public-address operation=main-ref status=none attempt=1 throttle=none`.
No publication fetch took place in that job. Both reports matched
the handoff and the publisher updated [issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14).
Mocked resolver data reproduced the refusal before connection. The
actual resolver answer is unknown. Do not weaken the address policy.

[Full rerun, attempt 2](https://github.com/daryll-swer/ip-geofeed/actions/runs/49501381994/attempts/2)
passed on unchanged `9ded59b`. Both reports and the publisher handoff
matched the current attempt. All nine authority queries, seven
observed routes and the single managed publication were evaluated.
Both public endpoints matched Git. The publisher closed #14
automatically. All 1,305 offline negative variations refused
recovery. This clears the hold, not the uncertainty about the
first resolver answer.

### Independent cross-layer checks

Local controls with a previous passing report pair: all 8,176
altered skip patterns were rejected; all 16 unchanged controls
passed. Varied each non-empty subset of the nine stage positions
with one shared reason and either unknown or zero expected work.
This does not cover every mixture of reasons. Tested 108 cases
around the invocation, attempt and snapshot-age boundaries. Of
45 simulated rerun pairs, only the current pair of passes closed
the mock issue. Superseded cases made no write.

The [inventory](tests/contracts/test_diagnostic_inventory.py)
checks emission sites and the [model](tests/reference/diagnostics.py)
specifies allowed placements, not permission to recover. Independent
checks removed each of 176 codes in turn. All omissions were detected,
including separate removal of the whole managed parser family. The
initial inventory missed a changed RPKI code, moved stage, aliased
emission and renamed limit. Retain these controls. Check the full
dynamic call, including the subject, byte-mismatch flag and number
of occurrences. The revised inventory detected an extra argument
and a duplicate at each of 38 dynamic sites. The strict walker
refused a simulated partial traversal error and symlink. This does
not establish runtime data flow or cover arbitrary indirection.

Compared 15,840 placements, 5,000 prerequisite cases and 4,312
work shapes. Replayed 3,168 informational changes against both
receivers on a public-only scope: six permissible and 3,162 rejected.
Four additional controls with a hidden query accepted redacted
notes. No live issue tests.

All 20 isolated guard changes failed the intended assertion with
passing controls. Counting IRR support and a missing lease reference
as two queries initially survived a projected example. In the
[new control](tests/properties/test_terminal_findings.py), two
attempts leave one pending slot. Two named interruptions compete
for that slot. The two compatible redacted findings can share the
other attempt; neither belongs to the conflict.

Initial local checks over `9ded59b`:

- Validation, comparison and strict checks passed: 710 tests (all
  680 previous IDs retained), 5,856/6,310 statements, 6,098/8,542
  measured branch arms. Required strict mypy passed. The separate
  advisory Any-expression check still flagged 23 production sites.
- Initial reviews covered the producer inventory. A fresh reader
  distinguished the recovered #35 publication from the pending
  test release. These are not the two final audits of accepted main.
- A permitted code can still come from the wrong branch. Separate
  mocked publication checks distinguished a failed HTTP status,
  a complete but different body and interrupted I/O. They caught
  a substituted code and an overwritten severity in memory.

Independent review of the 710-test candidate found gaps in test
controls, not evidence of a production incident. The revised tests
check receiver-only reservations, overwritten publication severity
and the owner and multiplicity of local-only errors. The audit
conflict cases now block transport in process and use a valid sibling
to prove that the guard is reached. Only the offline validator runs
in a child for these cases.

The expanded matrix includes every valid count triple through two
expected items, plus unknown scope. This covers two interrupted
attempts as well as one. Check 6,875 prerequisites and 5,488 work
shapes, including invalid orderings, along with the placement cases.

Focused verification passed 30 tests. Restricting interruptions to
exactly one unfinished attempt failed 88 cases, all at (2, 2, 0).
Bypassing admission sent all four conflicts to the transport sentinel.
The revised inventory retains all 680 baseline test identities and
adds 36. The first 716-test strict run passed (5,866/6,310 statements).
Follow-up review added cases within existing tests: distinguish zero
attempts from a route contradiction, leave unknown prefixed extensions
subject to generic rules and distinguish a stale 200 body from a 404
alongside interrupted I/O. Recheck the final diff before release.

Both review routes passed synthetic read, write-denial, network and tool checks.
Those checks establish the review environment, not a review verdict.
Use the protected PR record for the exact tree, independent findings,
hosted checks and production evidence. Before submission, review the
exact diff and handover independently in restricted text sessions.
Recheck affected evidence on any change to the base or candidate.
Do not use a text reviewer to execute tests.

Each step requires independent review, protected CI and production
verification on its accepted revision before the next deployment.
Record evidence on each PR. Reproduce any new defect, retain a regression
and repeat through a protected fix. Finish with separate requirements
and adversarial audits of the same unchanged main commit. Any change
resets both reviews. A green job alone is not release evidence.

### RPKI attempt identity

Both #36 workflows passed on the reviewed tree: 716 tests, nine
authority queries, seven evaluated origins, one managed publication.
Both endpoints matched Git. The publisher made no change.

The behaviour-first audit reproduced a producer defect offline.
Observe A and B. Plan A and C, attempt both and evaluate A only.
The resulting audit credited two attempts and retained the same
receipts as an interrupted lookup of B. Both outcomes were incomplete;
this did not demonstrate false recovery or a live scheduling error.
The live path normally plans from the observed set.

Baseline on `2c80eda`: independently enumerated both IP families,
observing A and B and planning AB, AC, A, ABC or C. For each planned
identity try no attempt, pending without a diagnosis, timeout,
valid or NotFound. Of 320 incorrect plans, 122 outputs failed
decoding. Among the remaining cases, 166 had incorrect work counts
and 66 retained receipts (overlapping categories). The 50 exact-plan
controls did not exhibit these defects. This is a synthetic test of
private work accounting, not a sample of production failures.

Two other observations were consistent with existing decisions:
late contradictions preserve evaluated counts but withdraw receipts;
a main change after the last successful currency check may go
unobserved during issue reselection. In a two-page mock, observed
supersession, a changed issue and a retry pause each stopped the
write. See [the race limit](docs/adr/0003-issue-reconciliation.md#consequences).

The producer now corroborates route identities in both progress
and finalisation. A finalisation-only fix left 288 incorrect progress
counts in the same matrix. With both paths checked, all 370 reports
decoded and agreed with the independent counts. No incorrect plan
retained receipts. Through the adapter and mock writer only the two
complete, valid controls requested closure. No wire, receiver, input
or network change. See [the contract](docs/evidence-contract.md#route-diagnostic-consistency)
and [regressions](tests/properties/test_route_findings.py).

Review found a second gap: rejected transitions left no identity
in the work set, and discarded details could suppress the missing
evidence notice. The producer now checks which private routes
support each retained diagnosis. A separate 512-case matrix varied
public or redacted routes, plan membership, attempts and results,
late calls, unbound stops and deadlines. Before correction: 24
undecodable reports, 68 disputes and 32 cases retaining receipts
after illegal work. After correction: none in those categories;
supported negative findings survived. Recheck both matrices on
accepted main. These cases do not attest remote queries.

Direct evaluation and batch submission previously disagreed in
eight of 50 active or frozen transition pairs. Both paths now use
the same transition rules. Across the independent inventory's
176 known codes and both APIs, 259 of 352 synthetic interruption
placements previously produced undecodable output. After admission
checks, all 78 legitimate placements survived. Four attempts to
insert report-only markers raised the expected error; the rest
decoded without a placement mismatch. The receiver is unchanged.

Review also exercised premature results and frozen contradictions
in 30 paired execution orders. Reject the new work without losing
an independently attempted sibling. When investigating a missing
diagnosis, compare retained contributor identities and reasons
before wire fitting. Tests that deliberately replace fields of a
frozen draft simulate internal evidence loss, not a public write
path or a demonstrated live incident.

The final review cases distinguished evidence loss from legitimate
compaction. Two pending contradictions shared one truthful marker;
losing one private diagnosis went unnoticed. Swapping the successful
and pending routes also changed the partial commitment without
changing counts. Compare against the original frozen route projection
before normalisation. Test equal copies, collection and wire limits,
rejected calls on completed and skipped stages, and both directions
of the diagnostic inventory. Coordinated fabrication of the original
and replacement evidence is outside this check.

Two draft checks distinguish malformed structure from recoverable
loss. A missing stage raised a lookup error and a duplicate could
silently retain receipts. Reject both before projection. Removing
the last attempt from a timeout left zero credited attempts but
suppressed the new missing-work marker. Recompute the marker after
qualifying the surviving findings, including sibling controls.

Caller ownership matters too. Changing a caller's IPv6 network
address after collection could change both commitments without
changing the verdict when the two addresses hashed alike. Recheck
by-value admission before and after snapshotting, including distinct
objects, mixed results and resets. The live caller does not mutate
the network objects. This is an offline robustness case.

Released in [#37](https://github.com/daryll-swer/ip-geofeed/pull/37#issuecomment-7738735484).
The reviewed tree passed 752 tests locally and on GitHub. Both
production jobs passed, the handoff matched and both CSV endpoints
matched Git. The accepted-revision replays preserved the 370 and
512 case results. All 96 ownership controls preserved output; 40
had changed on [#36](https://github.com/daryll-swer/ip-geofeed/pull/36#issuecomment-7735874722).

## Evidence redesign

Baseline: `ddf1658` (426 tests). Preserve the exact feed, policy, network
limits, workflow permissions and required validation. Review and release
each stage through a separate protected PR. Verify main before continuing.
Do not infer authorisation from this file.

1. Verified: [PR #23](https://github.com/daryll-swer/ip-geofeed/pull/23#issuecomment-7675225311) at `e47f113`. Three impossible v3 claims
   triggered a simulated closure despite zero policy delegations. Both
   receivers now derive obligations and reject contradictions.
2. Verified: [PR #24](https://github.com/daryll-swer/ip-geofeed/pull/24#issuecomment-7675494473) at `3b989c6`. Share protocol parsing, honour
   redirect delays, keep authenticated operations isolated.
3. Verified: [PR #25](https://github.com/daryll-swer/ip-geofeed/pull/25#issuecomment-7675857891) at `b892910`.
   Independent model, generated tests, inventory and test ID migration.
4. Verified: [PR #26](https://github.com/daryll-swer/ip-geofeed/pull/26#issuecomment-7676559192) at `65ff2fa`. Typed transitions, bounded
   receipts, atomic migration of both producers and receivers.
5. Verified: [PR #27](https://github.com/daryll-swer/ip-geofeed/pull/27#issuecomment-7676968454) at `1328ca7`.
   Scheduling decisions separated from I/O. Both hosted workflows passed;
   the reviewed tree matched main. Both reports matched the handoff.
   Seven observed origin prefixes were RPKI valid, the publication
   matched and the publisher made no issue change.

### Post-release review

The independent review of accepted main `1328ca7` covered the five
stages above. Corrections are in the
[review follow-up](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Afix%2Findependent-audit-findings).
Keep the hosted evidence on that PR, including its merge SHA: it
cannot be recorded in the commit that creates it. Next: verify the
[release checks](#release-sequence) and [deployment gates](#deployment-gates)
there. Stop on missing or conflicting
evidence. Once verified, no further rollout is planned.

Offline reproductions on `1328ca7`:

- Explicit failed input or currency work without a finding could
  project as a pass via the domain API. Production callers were not
  observed doing so. A finding limit in another stage could conceal
  a missing failure detail. One route evaluation could claim two
  failing prefixes. A fully selected /32 could also claim a missing
  managed reference.
- Ambiguous framing was checked only when reading a body. Repeated
  retry fields could combine into a date. An empty query was lost.
  A short synthetic sleep allowed a retry at 1 rather than 30 seconds.
- A source-only WHOIS object could imply an empty result. In both
  families a less-specific IRR route could obscure a contradiction
  between an observed route's NotFound and a covering VRP.
- Simulated removal of the issue marker during currency checks did
  not stop a close. A newer same-SHA run introduced during the ref
  read went unnoticed. No live issue mutation was used for testing.
- Direct invocation accepted optimisation. Independent test review
  found non-discriminating mutations and model-only negative cases.
  Check decision and retained detail separately from issue action.

Local corrections verified: the original counterexamples no longer
pass. Supported neighbouring controls still do. Tests check complete
and partial route labels, unrelated invalid partitions, interrupted
waits, repeated headers, rejected responses with cooldowns, typed
registry objects, both address families and changed run or issue
identity. The trace rules reject a repeated guard even across a wait.
The generated discovery cases now exercise both receivers. Replaying
the accepted PR #27 reports rejected 2,401 altered inputs.

539 tests passed, including all 518 previous IDs. Statement coverage
4,027/4,484 (89.8%). Ruff, formatting, strict mypy (126 files),
actionlint, limited scan, comparison, validation and whitespace
checks passed. Advisory production Any diagnostics remain at 23.
Independent architecture and security reviews cleared the corrected
code. V4, feed, policy, workflows, pins and protections are unchanged.
The [trust limits](ARCHITECTURE.md#offline-verification) still apply.
Separate GitHub reads and writes are not atomic.

Do not change the comment rule based on generic CSV quoting:
[RFC 8805 section 2.1](https://www.rfc-editor.org/rfc/rfc8805.html#section-2.1)
does not exempt quoted fields from the hash comment rule.

### Publication scheduling

[ADR 0022](docs/adr/0022-publication-scheduling.md). On `65ff2fa`,
the two short and delayed discovery controls passed. Clearing a source
mapping emptied a supposedly frozen feed. With a synthetic clock that
never advanced, the previous poll kept sleeping in both 120-second and
7,200-second windows (stopped after six calls). This is a laboratory
progress check, not a reported incident.

All 3,920 offline traces matched the baseline: 800 combinations of result, latency and selection;
960 boundary cases; 720 cache and late-wake cases; 1,440 cases using
the parent revision session with synthetic replies. Include the first
ordinary wake after 60 seconds: a draft scheduled a second wait to
6,510 instead of attempting the next sweep.

Additional checks inject pre-emption between action selection and
dispatch. A draft slept a full minute after 59.75 seconds had already
elapsed, and could start the second discovery guard at 7,110. After
correction the wake was at 60. The second guard started at 7,109.999,
but not at 7,110 or 7,111. A final clock read and a system call are
not atomic.

Two additional sets of 4,320 offline scheduler traces, with and without
dispatch delays, checked missing and superseded currency, stale action
results, terminal states, progress and guard windows. Stalled timers
stopped incomplete after one sleep. These simulated timings are not
service latency or a guarantee of real-time execution.

The [independent trace rules](tests/reference/scheduling.py) checked 108
generated one-URL cases. Removing guard checks or replacing the second
URL checkpoint with a generic check failed the intended regressions.
The production executor and parent session also agreed on two-URL
replacement sweeps at 7,095: a successful control evaluated both;
interrupting either download left one evaluated and no recovery.

Local gate: 518 tests, including every one of the 502 discovered IDs
at `65ff2fa` unchanged. All 426 original IDs accounted for, including
101 moved. Match the exact candidate SHA and tree on the scheduler PR
before relying on the results. Statement coverage 3,971/4,430
(89.6%). Strict mypy and Ruff passed on 124 files. Formatting,
actionlint, limited scan, validation, comparison and whitespace checks
passed. Independent architecture and security reviews cleared the
corrected code. No changes to feed bytes, policy, workflow permissions,
production dependencies or runtime pin.

### Execution receipts

See [ADR 0021](docs/adr/0021-execution-receipts.md) and the
[wire contract](docs/evidence-contract.md). Start from `b892910`
(487 tests). Compare actual work identities, not just the last count.
An empty partition commitment cannot substitute for an unevaluated
query. Preserve negative details when another proof is missing;
qualify disputed attributions rather than blaming the wrong prefix.

Development controls (rerun on the final candidate): 512 complete
cell partitions, 16,384 rejected cell mutations, 18 valid binary
sizes, 847 rejected malformed inputs. An independent pair of
synthetic reports passed; 1,257 mutations of receipts and versions
failed at both receivers. Separate stage, work and run-binding
mutations prevented recovery in 1,144 cases. These are offline
checks, not production observations.

Review exposed uncorroborated dispositions, a fabricated empty
cell trace, a misattributed feed failure, compaction losing skip
prerequisites and a replacement sweep borrowing earlier guards.
After corrections, tested 266 large reports across both modes with
4,096 delegated URL groups. All decoded with supported skips. The
largest used 32,703 child characters plus 65 for the run binding;
one more character with that binding was rejected.

Checked 576 sweep histories, 2,076 private-channel transitions and
16 child interruption or broken-reply cases after supersession.
No simulated obsolete run reached the issue API. The 800-case
timing trace matched the earlier release, including final checks.
Private checkpoints cannot prove an HTTP request actually occurred.

Local gate: 502 tests, all 487 previous IDs retained, 89.2% statement
coverage. Existing observation tests retain historical names but exercise
v4. Strict mypy and Ruff passed on 121 files. Formatting, actionlint,
limited scan, validation, baseline comparison and whitespace checks
passed. Advisory production Any diagnostics: 23. Independent reviewers
cleared the corrected implementation. The local inspector rejected
v3, oversized input, invalid bindings and unknown fields. See the
[mixed publication regression](tests/properties/test_receipt_compaction.py)
for byte mismatch plus unavailable receipts. On accepted main, both
reports matched the publisher handoff and seven observed route
evaluations passed. Both endpoints matched Git. Replaying the pair
offline accepted the originals and rejected 2,401 altered inputs.
See PR #26 above for hosted runs and issue state.

### Independent verification

[ADR 0020](docs/adr/0020-independent-verification.md). Of the 460
tests at `3b989c6`, 335 retain their IDs and [125 moved](docs/test-identity-migration.tsv).
No replacements. Compare method bodies as well as IDs: the workflow
fixture patch target moved with its helper and the ADR inventory grows.
The reference model must commit a prefix's selections only after
complete coverage. Keep incidence even where v3 exposes only totals.

Local cross-checks: 3,795 query partitions per IP family compared
with trusted-input reconstruction and per-address classification.
Replayed both PR #24 reports offline. The adapter and publisher
accepted the original controls and rejected 485 correlated pairs
with impossible authority counts or URL classifications. This does
not prove identity from v3 counts.

For two planned IDs and a third unplanned ID, enumerated 9,331
attempt/evaluation sequences through length five with a final finish.
Only the 66 model-complete traces completed in production. The model
also accepted 324 unchanged private controls and rejected 4,788
substituted or empty cell claims. Opaque group renumbering cannot
distinguish swaps which preserve all public incidence relationships.

Checked both wheel sets for the pinned interpreter using hashes.
Fresh macOS arm64 bootstrap, offline validation and deterministic
state-machine smoke check passed. Linux bootstrap and validation
passed on the PR and accepted main tree.

Local gates: 487 tests (27 new), 90.2% statement coverage. Strict
mypy and Ruff checked 111 files. Formatting, actionlint, the limited
scan, validation, baseline comparison and whitespace checks passed.
Production advisory Any diagnostics remain at 23. No production code
changes. In-memory guard removals reproduced the correlated omission
at each receiver. In 26 timestamp controls both accepted 14, only the
adapter accepted eight (two-second skew), and neither accepted four.

### HTTP delays

[ADR 0019](docs/adr/0019-http-retry-semantics.md). Baseline
`e47f113` followed all 1,200
positive-delay cases early (200 zero controls) and disagreed
about a two-digit 2071 date. Review identified a negative sleep
race, cross-origin cooldown interference and a non-progressing
120-second redirect. Preserve operation limits, public request
isolation and single-attempt writes.

Synthetic results: 1,170 date boundaries through both clients;
1,400 redirects (720 followed, 680 deferred); 300 timed chains,
60 rotating paths, 12 independent fixed requests, 360 transient
responses and 216 single-attempt write cases. All 15 rejected
redirects blocked an early second poll. A rotated Location could
not bypass the selected URL's delay; independent requests to the
destination were unaffected. A zero delay never overrode GitHub's
primary reset. Uncertain writes used read-back, not replay. No live
issue experiments.
Above-cap delays can remain unverifiable; see ADR 0019.

Local gates passed: 460 tests (447 retained), 90.2% statements.
Ruff, strict mypy (86 files), actionlint, limited scan, validation,
comparison and whitespace checks passed. Advisory production Any
diagnostics remain at 23. Independent architecture and security
reviews cleared the corrections. A fresh reader recovered budgets,
credential isolation, diagnosis and release gates.

### Policy-bound recovery

The offline policy matrix exercised the adapter and simulated issue
writer with 840 pairs per address family. The baseline permitted all
840 IPv4 closures. With the fix only 88 pairs per family allowed
closure; the other 752 did not. V3 cannot prove individual selections.
See [adapter](tests/integration/test_live_report_handoff.py) and
[publisher](tests/properties/test_authority_scope.py) regressions:
without delegation, reject publication (2 selected, 1 managed),
audit (1, 0) or both (2, 1). For the matrix, use an aggregate with
no delegation (16 closures), a delegated half (36), a disjoint
delegation (36), an equal delegation (0), a covering delegation (0)
or both halves delegated (0). Cross S=1..4
and M=0..S per mode, excluding M=0 in a passing publication.
Apply the [decision table](docs/adr/0018-policy-obligations.md#v3-decision-table)
separately, then require both passes.

Review also reproduced 15 false simulated closures among 140 pairs
for a single /32 with no delegations. Only one managed reference is
possible. In contrast, synthetic discovery on adjacent delegated
halves of IPv4 and IPv6 parents completed with one shared or two
distinct delegated URLs and no managed URL.
The revised bound agreed with all 980 synthetic pairs (16 closures):
single /32 and /128 (one each), managed /31 (four), disjoint single
addresses (one per family) and two-address parents with one delegated
address (four per family). Offline replay of the accepted PR #22
reports passed; 1,144 mutations blocked recovery. These checks do not
repeat geographic validation; see [limits](docs/adr/0018-policy-obligations.md#consequences).
All 120 missing-reference cases matched expectations (30 accepted,
90 rejected), including duplicate, redacted and unrelated labels.

At the raw selection limit the earlier count check allowed 1,018
impossible pairs. The revised rule matched all 4,096 pairs: 3,078
allowed and 1,018 blocked. Use a /16 with one interior /19, two
adjacent or separated interior /19s, or a disjoint /16. Cross S
from 4,093 to 4,096 with either class holding one to four URLs.
The 64 negative diagnostic controls confirmed 16 unsupported details
were qualified and 48 plausible details retained.

Five offline handoffs used actual adapter output and a mocked issue
writer. The adapter withheld each contradictory report (exit 2)
without losing the other; rejecting both left no output. None
closed the issue. A fully delegated warning kept it open and two
current passes closed it. See the unchanged [workflow](.github/workflows/live-audit.yml)
for the trusted job condition and independent outputs. These simulations
do not establish GitHub's behaviour during a live failure.

Three further handoffs used a mixed parent, S=1 and M=0. Both
receivers accepted the missing managed reference warning and
`no-managed-publications` skip. Relabelling either report as a pass
caused the adapter to withhold it. All three kept the issue open.
With the adapter bypassed in a simulation, a mixed audit claiming
S=1, M=0 as a pass alongside valid publication produced
`authority-scope-mismatch`, not closure.

Local verification: all 426 baseline IDs retained; 447 tests passed.
Statements 3,247/3,609 (90.0%), informational branch arms 63.6%.
Validation, candidate comparison, whitespace, Ruff, strict mypy
(85 files), actionlint and limited scan passed. Advisory expression
diagnostics: 23 source, 9 tooling, 995 tests. No source increase.
Independent architecture and security review cleared the corrections,
including the managed selection minimum for warning reports. A fresh
reader recovered the design, diagnostic boundaries and deployment gates.
Feed, policy, workflows and dependencies are unchanged.

Hosted verification passed on the reviewed tree. See PR #23 above.

### Release sequence

Confirm [deployment approvals](#deployment-gates) for branch push, PR
and external checks. Check the tested tree, PR validation, read-only live
report and skipped writer. Require approval of the reviewed revision
before merge. After merge verify both main workflows, actual report
handoff, publication bytes and issue state. Record evidence on each PR.
Stop on discrepancies. Roll back via protected PR only.

## Final evidence and HTTP

Branch: `codex/final-evidence-and-http`. Base: `03fa848`, 411 test IDs.
[ADR 0017](docs/adr/0017-final-evidence-and-http.md) records the fixes.
All five primary regression tests failed with the previous implementations
substituted in memory and passed with the corrections.

- [Registry](tests/unit/test_registry.py): an older WHOIS URL survived a
  newer absence; the legacy remarks marker ignored case. All 972
  synthetic registration combinations now agree with the selection rules.
- [Transport](tests/unit/test_transport.py): interim status hid the
  final response; retries disregarded server delays. Checked 600 interim
  sequences, 92 response boundaries, 126 framing limits, 360 delay cases
  and 1,170 date boundaries. A rotating redirect cannot bypass the wait.
- [Publication](tests/unit/test_publication.py): a late download could
  exhaust final confirmation. Review also reproduced a slow regular
  lookup doing the same. Rechecked 256 full-window and 864 variable-window
  timing cases, plus 288 pre-refresh cases. A missing body is not a
  mismatch. Test [diagnostic timeouts](tests/unit/test_reports.py)
  separately from lost currency.

Local gates and independent reviews complete. All 411 baseline IDs
retained, 426 tests passed. Statement coverage 89.7%; branch arms
63.0% (informational). Validation, comparison, Ruff, strict mypy on
84 files, actionlint and limited pattern scan passed. Advisory
expression diagnostics: 23/9/952 in source/tooling/tests respectively.
These are not a count of defects.

At commit time hosted checks are pending. See the
[release PR](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Acodex%2Ffinal-evidence-and-http)
for the reviewed SHA, deployment and remaining work. Next: check
the PR tree, required validation, read-only audit and skipped
writer. Merge only with authorisation and green checks. Confirm the
accepted tree, both main workflows and reports, both public endpoints
and issue state. Stop on discrepancies; record hosted results on the PR.
Keep the geofeed, policy, dependencies and workflows unchanged.

## Publication integrity

Release branch: `codex/publication-integrity`, based on `e975cdf`, 403 test IDs.
Baseline reproductions: weak revalidation gave a false two-URL pass;
slow polling consumed the rediscovery reserve; local publication accepted
different policy bytes; the adapter loaded ISO data with a synthetic
credential in scope; HTTP 520 failed to trigger ambiguous write read-back.

1. [ADR 0016](docs/adr/0016-publication-integrity.md) implemented.
   The two-URL counterexample now detects divergent bytes. Slow mock
   downloads yielded to rediscovery at 6,600 of 7,200 seconds.
   All nine CSV/policy input combinations preserved mismatch versus
   missing evidence. The site-free parent isolated both test children.
2. Independent offline checks covered 800 timed polling scenarios,
   2,423 truncated framed responses and 216 write outcomes, including
   all 5xx statuses for POST and PATCH. No live mutations were tested.
3. Local gates passed: all 403 prior IDs retained, 411 tests, 89.5%
   statement and 62.6% informational branch-arm coverage. Validation,
   comparison, Ruff, strict mypy (84 files), actionlint and limited
   pattern scan passed. Advisory expression counts: 24/9/920 in source,
   tooling and tests. Independent architecture, correctness, security
   and documentation reviews completed. Existing protections for 408
   and 425 writes remain covered, independently of read retries.
4. [PR #21 production verification](https://github.com/daryll-swer/ip-geofeed/pull/21#issuecomment-7673248085)
   confirmed the reviewed tree, both workflows, both endpoints,
   both current reports and unchanged issue state. The review identified
   the four follow-up cases above.

## Authority scope and recovery (merged)

Release branch: `codex/authority-scope-recovery`. Base: PR #19, `ad80352`,
388 test IDs, 89.1% statements and 62.1% branch arms (informational).
Independent fault injection exposed false recovery for a shortened
authority plan and a rejected report for a late feed I/O error.
Neither is evidence of a production incident.

1. Reproduced both defects with offline regressions. A separate publisher
   matrix allowed 36 of 64 simulated closures on the baseline; only one
   matched the event scope. No real issues were changed in these tests.
2. [ADR 0015](docs/adr/0015-authority-scope.md) binds authority to
   candidate and delegated identities. Fault injection covered every
   single omission and a substitution in both modes. The shared record
   parser matched the baseline on 2,160 synthetic cases.
3. Implemented both receiver checks, stage-specific I/O errors, recovery
   independent of presentation and shared independent wire fixtures.
   The matrix now permits only the matching pair. A separate 108 cases
   varied the accepted input and delegations. Simulated rediscovery kept
   the original obligation across omissions, substitutions and I/O loss.
4. Offline gates passed: 403 tests, retaining all 388 prior IDs; Ruff,
   strict mypy (84 files), actionlint and limited pattern scan. Advisory
   expression diagnostics: 24/9/886 for source/tooling/tests. Independent
   review identified loss of warnings on scope errors; the corrected
   adapter logs safe diagnostics without exporting a contradictory pass.
   A fresh document review distinguished routing rows from authority work.
5. [PR #20 verification and review](https://github.com/daryll-swer/ip-geofeed/pull/20#issuecomment-7672905353)
   confirmed production, both endpoints, the two current v3 reports and
   unchanged issue state. The findings inform the current task.

Do not infer authority identities from counts. Preserve the geofeed,
policy and workflow permissions. Stop on unsafe results; no direct
push to main, live issue experiments or automatic rollback.

## Evidence integrity and Python hardening (previous rollout)

Baseline: `f1e6417`, 334 test IDs. Four protected PRs, in sequence:

1. **Verified (phases 1-2, [#16](https://github.com/daryll-swer/ip-geofeed/pull/16)):** [v3 evidence](docs/evidence-contract.md)
   for both producers, the adapter and the publisher. Independent reviews
   found and rechecked fixes for clock contradictions and mixed attempts.
2. **Verified (phases 3-4, [#17](https://github.com/daryll-swer/ip-geofeed/pull/17)):** [input and transport failures](docs/adr/0013-error-boundaries.md)
   and the discovery cap on distinct work.
3. **Verified (phase 5, [#18](https://github.com/daryll-swer/ip-geofeed/pull/18)):** [structured diagnostics and typing](docs/adr/0013-error-boundaries.md#structured-diagnostics-and-typing).
4. **Merged (phases 6-8, [#19](https://github.com/daryll-swer/ip-geofeed/pull/19)):** independent guard tests, shared inventory,
   [verification review](docs/adr/0014-verification-strategy.md) and recovery.

### Recovery

The fourth PR merged at `ad80352`. For the next release use the
[current task](#final-evidence-and-http) and [offline gates](AGENTS.md#validation-entry-points).
Check the exact tested tree, required `validate`, read-only audit and
skipped PR writer. Check both main workflows, current v3 report bindings,
public bytes and issue reconciliation before declaring success.
Stop on discrepancies. Do not infer write approval from this file.

External data and service availability can change. Aggregates cannot
prove real-world truth. The revision channel assumes trusted peers and
the final GitHub currency check is not atomic with a write. Old or
partial reruns are not recovery evidence. Use a new protected PR for a
revert; keep the v3 producer, adapter, publisher and fixtures together.

### Verification evidence

Isolated guard removals demonstrated why raw row counts, observation
constraints, RPKI scope, clock windows, run binding and explicit final
confirmation matter. The controls check simulated issue payloads, not
live issue writes. On the merged phase 5 runtime, an independent grid
accepted 330 and rejected 3,030 observation combinations as expected.
Review found that skipping whole bytecode directories could hide source.
The walker now checks caches alongside symlinks, unreadable paths and
FIFOs. Replacing it in memory with the old traversal produced 36 failed
assertions; restoring it passed all seven inventory tests. A 3,903-name
grid agreed with `*.py` after correcting dot-only stems in the walker and
Git membership check.

Offline: 388 tests passed, retaining all 373 prior IDs, including the 334
baseline IDs. Standard discovery found the same cases but changed the
import path. Validation, comparison, whitespace, Ruff, strict mypy (80
files), actionlint, statement gates (89.1%) and limited pattern scan
passed. Branch arms (62.1%) are informational. The advisory expression
probe on this expanded inventory reported 24/9/848 diagnostics. Both
the network data and workflows are unchanged. A documentation-only
review recovered the v3 contract, scope, approval gates and next checks.
Architecture and security reviewers cleared the corrected inventory.
For hosted results and the next safe action, see [Recovery](#recovery).

### Phase 5 measurements

The three new mypy options rejected deliberate counterexamples. Removing
the tools target in memory failed the command contract. The advisory
expression check on all 78 files went from 51/23/833 to 24/9/833
diagnostics in source/tooling/tests respectively. These include library
types, reflection and mocks; they are not a count of bugs or a required gate.
All 373 tests and strict checks passed. Independent review compared
eight v3 serialisations byte-for-byte with the previous implementation.
The read-only `./geofeed check-runtime` on the merged runtime confirmed
the pinned release against the stable listing. This was not a scheduled run.

## Rollout evidence

[PR #19](https://github.com/daryll-swer/ip-geofeed/pull/19) at `ad80352`:
[validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49104851575)
and [live checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49104851611)
passed.

[PR #18](https://github.com/daryll-swer/ip-geofeed/pull/18) at `824fa78`: 373 tests;
[production](https://github.com/daryll-swer/ip-geofeed/actions/runs/49103403506)
passed both v3 reports, 9 authority prefixes, 7 observed routes and
1 managed publication. Both endpoints matched 425 bytes; `issue-unchanged`.

[PR #17](https://github.com/daryll-swer/ip-geofeed/pull/17) at `e802510`: 371 tests;
[production](https://github.com/daryll-swer/ip-geofeed/actions/runs/49102510833)
passed both v3 reports, 9 authority prefixes, 7 observed routes and
1 managed publication. Both endpoints matched 425 bytes; `issue-unchanged`.

[PR #16](https://github.com/daryll-swer/ip-geofeed/pull/16) at `5450721`: 356 tests;
[production](https://github.com/daryll-swer/ip-geofeed/actions/runs/49101441980)
passed both v3 reports, 9 authority prefixes, 7 observed routes and
1 managed publication. Both endpoints matched 425 bytes; `issue-unchanged`.

## Historical releases

The following release notes describe earlier versions, not current
instructions. Only [v3](docs/evidence-contract.md) is accepted now.

## PR #15: reliable publication revision checks

[PR #15](https://github.com/daryll-swer/ip-geofeed/pull/15) merged at
`f1e6417`. Validation and both live reports passed; all three authenticated
revision checks returned 200 on their first attempt. Both public endpoints
matched the accepted bytes and the publisher left #14 closed.

### Evidence

- [PR #13](https://github.com/daryll-swer/ip-geofeed/pull/13) merged with
  the tested tree. [Production validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49091480740)
  passed 315 tests on Linux. Both public URLs matched the accepted CSV.
- [Attempt 1](https://github.com/daryll-swer/ip-geofeed/actions/runs/49091480697/attempts/1)
  passed the audit. Publication stopped at the first public GitHub main-ref
  read, before registry discovery or byte comparison. The publisher opened
  [#14](https://github.com/daryll-swer/ip-geofeed/issues/14). A separate
  local publication check passed on the same SHA.
- [Attempt 2](https://github.com/daryll-swer/ip-geofeed/actions/runs/49091480697/attempts/2)
  passed both v2 reports: nine authority prefixes, seven observed routes,
  one selected feed and one managed publication. The publisher logged
  `issue-closed`; GitHub records automatic closure as completed on
  2026-12-13 at 09:18:02 UTC. No manual issue change.
- At `400c69c`, publication used [anonymous reads](src/ip_geofeed/github/currency.py).
  Offline 403 (ordinary and throttled), 404 and 409 responses all produced
  `api-http-status`; repeated 429 and 503 produced `http-transient-status`.
  The original status is unknown. Do not report rate limiting as proven.

### Candidate and verification

- [ADR 0011](docs/adr/0011-publication-currency.md): trusted read-only
  revision checks, isolated child environments and bounded diagnostics.
  The local operator check stays anonymous. No change to issue-write
  permissions, v2 schema, routing policy or feed data.
- Offline: validation, comparison with HEAD, `git diff --check` and
  `./geofeed check` passed. All 315 baseline IDs retained, 334 tests
  passed. Statement lines 2,790/3,154 (88.5%); informational bytecode
  arms 2,278/3,668 (62.1%). Ruff lint and format, strict mypy (75 files),
  actionlint and limited pattern scan passed. A documentation-only reader
  recovered the diagnosis, trust boundaries, verification and approval gates.
- CSV unchanged (425 bytes, 11 CRLF lines, nine prefixes). Policy, required
  validation and maintenance workflows, issue job and issue logic unchanged.
  A separate shell matrix admitted only three exact contexts out of 84.
  Synthetic responses across 240 status, delay and budget combinations
  exercised the authenticated reader without an external request.
- Architecture and security reviews identified missing final confirmation,
  loss of slow discovery failures and a cancellation window. Both reviewers
  cleared these findings after correction. In separate offline process
  tests, replacing final confirmation with an ordinary lookup or omitting
  it completely produced child passes that the adapter rejected.
- The private stream assumes trusted peers making one request at a time.
  It does not authenticate processes or prove that external work occurred.
  A cancellation cannot retract an already exported report.
- Hosted results are recorded on the PR. Do not reopen #14 as a test.
  Roll back the reader, workflow, adapter and contracts together if needed.

## PR #13 verification: evidence v2 and workflow contracts

Based on merged PR #12 (`3189419`). Baseline: 290 test IDs. In v1 a warning
could conceal missing authority, feeds or publication without closing
an issue. All three counterexamples reproduced before migration.

- [Evidence v2](docs/adr/0009-execution-evidence.md): both operations,
  adapter and publisher used v2 only at this revision. Independent tests cover omitted
  finalisation, partial work, justified skips and mixed-version recovery.
  Architecture and security follow-up confirmed the finalisation, deadline,
  supersession, unknown scope, mismatch, currency and symlink corrections.
  A fresh reader recovered the decisions, constraints and approval gates.
- [Workflow contracts](docs/adr/0010-workflow-contracts.md): independent
  offline change to development dependencies and tests, not production YAML.
  Fresh macOS arm64 and hosted Linux bootstrap passed.
- Combined working tree: validation, comparison with HEAD, whitespace
  checks and `./geofeed check` passed. All 290 baseline IDs retained,
  315 tests passed. Statement lines 2,696/3,053 (88.3%); informational
  bytecode arms 2,226/3,586 (62.1%). Ruff lint and format, strict mypy
  (74 files), actionlint and limited pattern scan passed. The CSV, policy
  and three workflow files matched baseline bytes.
- Additional offline checks: 150 audit and 288 publication simulations;
  15 report/recovery and 11 workflow guard removals caught in memory.
  All 18 workflow tests passed with reformatted and reordered workflow
  inputs. These are not hosted results or proof of remote evidence.
- Tested snapshot (not a Git commit): SHA-256
  `d2789f9b0f81be1d8356ff53c7601696f7e4c91f61e9828b16ff21b7dfffd90c`.
  Hash the concatenation of each sorted repository-relative path, NUL
  and binary SHA-256 of its bytes for the 100 tracked and non-ignored
  untracked files excluding this changing status record.

**Review order:** first review report code, adapter, fixtures, non-workflow
tests and ADRs 0008/0009. Separately review the development pin, workflow
tests and parser with ADRs 0005/0010. The four root documents and ADR
inventory test integrate both changes. No production YAML edits.

Hosted verification and recovery are recorded [above](#evidence).
Retain the [deployment gates](#deployment-gates) for future changes.

## Previous verification record (superseded by PR #12)

The 280-test candidate [`9d8223b`](https://github.com/daryll-swer/ip-geofeed/commit/9d8223bd9399af71ededa3ba4403b6b5ef777cf3)
was committed and pushed. The remote feature ref matched the full local
commit ID; `main` remained at `d423998`. That push did not request a PR.

All four [review findings](docs/reviews/2026-12-13-hardening.md)
are addressed. The [verification rules](docs/adr/0005-strict-verification.md#verification-failure-modes)
cover command order and execution, coverage failures, per-suite execution,
fixture exits, the audit hook and site-free launcher. No production package,
workflow, dependency, policy or geofeed changes relative to `9d8223b`.

- All 280 baseline IDs retained. The full check passed 290 tests, Ruff lint
  and formatting, strict mypy, actionlint and the limited pattern scan.
  In-process source coverage is unchanged; it does not measure the runner.
- Separate in-memory checks rejected all 13 altered workflows (previously
  two) and all 24 ordered mixed-suite skip cases (previously none). Three
  compile failures returned 1 and attempted each later gate once.
- Independent review exposed a pin-drift test failing for the wrong reason.
  The corrected test fails when only the pin consistency guard is removed.
  Coverage errors omit source; Ruff and test tracebacks may still show it.
- The three extra mypy restrictions passed across 72 files. Expression-level
  checks remain diagnostic, not a CI gate. No typing policy change.

[PR #12](https://github.com/daryll-swer/ip-geofeed/pull/12) merged at
`3189419`. Its [validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49086001383)
and [live checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49086001364)
are historical evidence for v1 only.

### Earlier branch checkpoint

Branch `fix/geofeed-evidence-and-reconciliation` starts at `d423998` (264 tests).
The four fixes cover missing RPKI evidence on observed routes, malformed
RDAP relationships, CRLF issue bodies and deadline crossings during polling.
The CLI, v1 report shape and CSV bytes are unchanged. Local validation and
comparison passed. In-memory substitution of the original producer, consumer,
RDAP, issue and polling behaviour broke the corresponding new regression tests.

Independent review found malformed relation text, loss of the specific
missing-RPKI finding at the report cap and a contradictory marker alongside
route results. All three now have regression tests. A fresh reader recovered
the purpose, controls, troubleshooting and approval boundaries from the docs.

Offline checks: all 264 baseline test IDs retained, 16 added, 280 passed.
Statement lines: 2,377/2,713 (87.6%); informational bytecode arms:
1,741/2,890 (60.2%). Ruff lint and formatting, strict mypy (72 files),
actionlint, the limited pattern scan and diff whitespace checks passed.
The CSV matched the baseline hash below. A separate 36-case offline matrix
checked the producer, workflow adapter and issue recovery together.

## Baseline and rollout

- Baseline `1db0014`: 96 passing tests. Preserve 425 bytes, 11 CRLF lines, nine prefixes and SHA-256 `2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16` for this migration. This is not a ban on approved geofeed updates.
- [PR #7](https://github.com/daryll-swer/ip-geofeed/pull/7) merged at `ed28bef`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211213) passed 106 tests. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044211191) passed APNIC discovery, selected feeds, RPKI for seven observed prefixes, exact publication and issue reconciliation without mutation. Both public URLs matched the baseline bytes.
- [PR #8](https://github.com/daryll-swer/ip-geofeed/pull/8) completed the package migration at `4e89450`. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044976914) passed 163 tests (84.9% in-process statement-line coverage), Ruff, strict mypy, actionlint and the limited pattern scan. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044976908) passed for seven observed routes and both publications matched; the publisher made no change. [Maintenance](https://github.com/daryll-swer/ip-geofeed/actions/runs/49044986695) verified the pin at that time.

## Engineering hardening

1. [PR #9](https://github.com/daryll-swer/ip-geofeed/pull/9) merged at `cf815a6`: stdout-only audit and publication, bounded findings, explicit evidence errors and validated recovery. See [ADR 0008](docs/adr/0008-live-reports.md). [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49074894897) passed 215 tests (86.3% in-process statement-line coverage). [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49074894763) passed APNIC, selected feeds, RPKI for seven observed routes, exact publication and issue reconciliation without mutation. Both public endpoints matched the baseline.
2. [PR #10](https://github.com/daryll-swer/ip-geofeed/pull/10) merged at `a453454`: corroborate RIPEstat statuses, preserve both mixed invalidity reasons, reject malformed numeric types and block IRR-only fallback on conflicting lease evidence. See [ADR 0002](docs/adr/0002-independent-validation-and-publication.md#clarification-corroborating-route-evidence). [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49079329095) passed 232 tests (87.3% in-process statement-line coverage). [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49079329142) passed both reports, including seven observed routes. The publisher made no change and both public endpoints matched the baseline.
3. [PR #11](https://github.com/daryll-swer/ip-geofeed/pull/11) merged at `d423998`: isolated test discovery, fixture-exit checks, informational branch measurement and import contracts. [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49080773253) passed 264 tests, 87.4% statement lines and 60.3% bytecode arms. [Trusted checks](https://github.com/daryll-swer/ip-geofeed/actions/runs/49080773260) passed for seven observed routes and exact publication, with no issue change. See [ADR 0005](docs/adr/0005-strict-verification.md) and [ADR 0006](docs/adr/0006-http-boundary.md).

## Deployment gates

Confirm user authorisation for branch push, PR submission and external checks before performing them. These are separate from production approval. Stop before **each** merge for explicit user approval of the reviewed revision. Recheck branch protection, candidate identity, required validation, read-only live audit and skipped PR writer. Do not stack changes on an unverified release.

After each approved merge, verify the accepted main SHA, [validation](https://github.com/daryll-swer/ip-geofeed/actions/workflows/validate.yml), both [live reports and publisher](https://github.com/daryll-swer/ip-geofeed/actions/workflows/live-audit.yml), APNIC, observed routes, RPKI and exact bytes at both public URLs. Record outcomes on the PR; stop on discrepancies. Verify the [maintenance summary](https://github.com/daryll-swer/ip-geofeed/actions/workflows/python-maintenance.yml) separately when affected.

## Operational limits

- Registry discovery remains unsigned. The operator owns geographic accuracy. Route evidence is limited to observed paths. External availability, cache convergence and final issue-write races cannot be guaranteed.
- The [earlier publisher incident](https://github.com/daryll-swer/ip-geofeed/actions/runs/49035584344) lacked a recorded HTTP status; throttling was never proven. [PR #4](https://github.com/daryll-swer/ip-geofeed/pull/4) added bounded authenticated reconciliation. The temporary exercise stopped on immediate read-back; later reconciliation completed the lifecycle on [closed test issue #5](https://github.com/daryll-swer/ip-geofeed/issues/5). Do not reopen it or restore the temporary workflow. Use offline simulations.
- [ADR 0003](docs/adr/0003-issue-reconciliation.md) governs ambiguous writes. Do not weaken checks, change policy, edit network state or bypass protection to make a job pass. Recover through a reviewed revert PR.
