# Live evidence contract

The two operations emit separate v4 JSON reports. These are repository
rules, not limits imposed by an RFC, APNIC or RIPEstat. Execution answers
"what completed?"; the observations below answer "is that claim possible?".
Both tests are necessary. See [ADR 0021](adr/0021-execution-receipts.md).

## Envelope

| Field | Source and admissible values | Missing or contradictory |
| --- | --- | --- |
| `version` | Integer 4 in both modes | Reject, including old versions |
| `mode` | Expected command: `audit` or `publication` | Reject a swapped result |
| `revision` | Full lower-case commit SHA matching this invocation. An unbound local audit may use null; never CI. | Cannot establish recovery |
| `outcome` | Derived from stages and findings. In order of precedence: superseded (3), incomplete (2), failure (1), warning (0), pass (0). | Reject disagreement, including with the child exit code |
| `stages` | Exactly the stages for the mode, below | Missing work cannot pass |
| `findings` | At most 100 bounded findings, including truncation markers | Lost actionable evidence is incomplete |
| `observations` | Routing snapshot below; empty object for publication or absent routing evidence | Cannot substitute an empty snapshot for unavailable evidence |
| `discovery` | Distinct URL counts from registry selections, or null if unknown | Unknown is not zero |
| `receipts` | Execution evidence below | No recovery from missing, inconsistent or partial evidence |

Emit one compact ASCII JSON line. The producer limits the JSON to
32,703 characters, then writes one LF. The adapter's framing ceiling
is 32,768 characters excluding the required LF; it also checks that
the actual run binding fits. The final forwarded JSON must not exceed
32,768 characters, excluding the output key and line terminator.
Reject duplicate JSON keys. Counts are non-negative integers, never
booleans, strings or floating-point values.

The child must not supply `run`. For handoff to the publisher the adapter
adds exactly `"run":{"id":123,"attempt":2}` (illustrative values) from
`GITHUB_RUN_ID` and `GITHUB_RUN_ATTEMPT`. Both are positive integers.
The publisher checks both reports against its **own** environment. The
same commit in a different run or attempt cannot establish recovery.
Reserve 65 characters for this addition (two 20-digit numbers).

## Producer finalisation

Treat execution collection as provisional. A draft has no outcome,
process status or wire record. Only the detached final result may
answer those questions. Never compute the command exit from an
earlier stage summary. Re-encoding a final result cannot change it.

Bind mode and revision when constructing the collector, before any
work. They cannot be reassigned or deleted. A detached draft cannot
transfer progress to another revision or mode. Reject such changes
before fitting the report. The receivers must still compare the wire
identity with their own invocation and accepted revision.

Separate snapshots must not share mutable IP network instances
with each other or the collector. Preserve opaque identity keys
without invoking user copy hooks. A shallow replacement of one
draft is not another call to the collector. Deduplicate equal public
findings in first-seen order after qualification, before applying
the wire limits. Do not merge their private contributor obligations.
Check cardinality and membership when copying a set: a mutated key
can collapse onto another key or leave a stale hash. Do not restore a
manually removed diagnosis on the strength of an unrelated collection
loss marker.

Before interpreting a detached finding, compare it with the original
collector rows. The only additive exception is an unlabelled input
warning from the local parser vocabulary. Require the same completed
input evaluation in both the original and supplied draft. Only the
collector may introduce extensions. The input evaluation belongs to
the revision, not the APNIC discovery generation. Rediscovery resets
authority and downstream work, not that evaluation.
Reject invented timeouts, loss markers,
informational notes and severity changes. Omit unsupported additions,
retain independently supported rows and withhold receipts. An injected
marker cannot trigger compaction repair. Restoring supersession keeps
qualified advisories without restoring withdrawn work.
Before hashing supplied rows, reject drafts longer than the original
collection plus 200 rows (a full public batch and its replay).
The original collection has separate per-stage limits.

An input evaluation cannot first be committed after dependent stages
have started. Scoped publication discovery requires confirmed currency.
These are collector preconditions, not timestamps the receiver can
verify. Treat out-of-order calls as programming errors. Discovery and
work counts must be exact integers, never Boolean or float substitutes.
Only unknown expected work may be null.

At scope admission, retire unscoped registry and URL diagnoses, not
the informational note about unsigned discovery. Missing ownership
precludes receipts even if later work succeeds. Require a surviving
contributor for every scoped warning or failure except a corroborated
cross-query collision or a justified empty publication.

For scoped work, admit the exact URL set, not just its size. Audit
can use selected URLs from completed queries during partial discovery.
Replay their registration cells before admitting the URL plan. Check
network bounds on every occurrence, even equal but separately allocated
query and registration keys. Later loss is not retroactive admission. At scope
adoption, retire earlier unscoped plans immediately; require a reset
before starting a new one.
Publication requires accounted authority without a failure and only
managed URLs. Before a publication plan or an empty managed skip,
replay cell coverage for every required registration and reconcile
both URL totals. A direct evaluation without a witness is insufficient,
even if the URL is shared. Bind the set at sweep start and clear it on reset. Later
discovery cannot authorise even an identical earlier comparison. Reject
the wrong plan before counting attempts. Recheck
actual contributors against the original selection before retention,
even without receipts. A damaged registration label alone does not
undo a separately supported comparison or establish recovery. Keep an
optional publication prefix only with surviving managed registration
evidence for that URL. Multiple labels for the same URL observation
do not constitute separate results. Omit ambiguous labels, not the
underlying observation.

For authority and downstream work, scrutinise diagnostics recorded
on either side of the draft boundary. Require a common eligible
contributor from the same discovery generation or a separately
supported stage guard. A repeated result key cannot substantiate a
diagnosis, irrespective of row order. Discarding a contested RPKI
result cannot establish that the lookup is pending. Removing a binding
must not remove the obligation. Restoring supersession restores a
stop decision, not withdrawn evidence. Count only authority and URL attempts
and unique matching results common to both snapshots. Resetting a
stage invalidates its private evidence immediately, before any replan.
A partial audit may retain independently witnessed selections.
Losing only a registration cell prevents recovery and removes dependent
attribution, not independent evidence of completed queries or a byte
mismatch. Shared URL work does not transfer a prefix's delegated role.
Reject a foreign collector, mode or revision even if all counts and
epochs match. The collector identity stays private to the draft.
Reject an authority plan larger than the 1,024-prefix union limit before
the first attempt. A publication attempt can span a currency refresh;
committing its result requires a conclusive positive head check since
the latest refresh. Supersession cannot legitimise historical publication
work after an authority failure, including a reference collision. A
confirmed stop without publication work remains valid.

Publication needs full authority. A confirmed post-input supersession
preserves the historical input and currency counts. Those counts
cannot restore a withdrawn input diagnosis or permit recovery.
On confirmed supersession a reset invalidates the sweep plan, attempts
and results. Keep the currency stop and skip the abandoned publication.
Without a confirmed stop, losing the input or currency binding invalidates
dependent work. An actual missing authority evaluation cannot support
publication in v4. This differs from losing registration cells alone.
Check query eligibility and cell conflicts against the same individually
viable claims. Removing a conflict first can conceal another one. Missing skip justifications cannot
be regenerated from a stage summary. Before input, only a clean parent currency check may supersede.
Reject partial input, earlier skips, child work or diagnostics, and
prior discovery generations. The parent must explicitly skip authority
as stale before finalisation and bind the run before delivery. Require
its empty receipt. After input a confirmed stop can survive incomplete
authority without making the missing work complete. Discard even loss markers from
replaced discovery generations. Collision claims require
surviving completed witnesses with a common reference across roles.
Match each contributor's generation, partition, disposition and
coverage separately. Loss of an unrelated partition still prevents
receipt issuance, but must not erase an independently proved collision.

Keep a private snapshot of the evidence behind that identity.
Changing public work while leaving the revision untouched must not
issue receipts. Include equal-count substitutions and removal of an
adverse finding in the negative controls. Equal value copies and
reordered stage rows are not substitutions. Additional input warnings
cannot improve a verdict. Preserve supersession from the original,
not a replacement. Bind network values without copying opaque work
IDs: their identity may be significant. The binding does not
defend against fabrication of the private original itself.

Require exactly one execution row per stage for the draft's mode,
in any order. Missing, duplicate or foreign rows are structural
programming errors: raise `ValueError` before projection. Do not
invent a replacement stage or issue a verdict for a malformed draft.
The private route binding is required on every audit (including an
RPKI skip) and forbidden on publication. Treat a mismatch as the
same kind of structural error, not a reason to bypass qualification.
Deleting or contradicting the observation while keeping a completed
BGP lookup and its original private proof is also a structural error.
A genuinely interrupted or replaced lookup is not a completed one;
report it as incomplete and do not credit the previous route checks.

A final publication availability guard requires the same generation,
the same work plan and at least one planned URL still missing a result
in both snapshots. An extra result or a different unfinished URL does
not establish that observation.

| Boundary | Required proof | Negative control |
| --- | --- | --- |
| Collection | Diagnosis bound to actual work before redaction or loss of detail | Swap the failed identity but keep the same stage, count and severity |
| Discovery replacement | New generation owns its selections, dispositions and diagnoses | Reuse the same URL after resetting authority |
| Final sweep | Record actual contributors before combining identical failures | Let one managed URL supply a different URL's failure |
| Projection | Mandatory identity evidence matches the frozen work | Missing observations or unprojectable identities do not pass |
| Retention | Keep decisive representatives, prerequisites and loss markers | Saturate the finding and byte limits together |
| Final output | One fitted ASCII body, one outcome and one matching exit | Mutate the collector or a returned document after finalisation |

Size the actual representation including the final outcome, any loss
marker and the binding reserve above. Each reduction must make
progress. A marker is not evidence of execution. Missing mandatory
evidence requires an incomplete result, not success with reduced
detail. Confirmed supersession still prohibits issue handling.

Private identity evidence may explain several results with the same
public text. It is not a new wire field. Never expose URL identities
to prove attribution. The receiver independently reconstructs its
verdict and must not call producer finalisation to verify it.

Check each private fetch **before** merging identical public messages.
For example, if A reports both an HTTP failure and a byte mismatch,
and B independently proves a mismatch, only B can support that detail.
Dispute A, retain the supported mismatch and withhold recovery. Repeating
one result is not a conflict. A prefix query is not a single fetch: its
registration cells can reach different conclusions.

For a shared download, ordinary parse warnings and a subsequent
deadline have one reporting prefix. A delegated scope warning belongs
to the particular delegated reference and need not share that prefix.
For publication, one mismatch can have one accompanying diagnostic
interruption. Disputing secondary reasons does not invalidate a
complete body comparison. Check all orders, including identical
repeats, and clear this evidence when the sweep is replaced.

An interruption of a specific download needs the attempted URL even
if its public label is absent. Do not attach a sweep guard or a
stage-wide deadline to a remote response. Publication must stop for
a recorded authority failure even when its diagnostic attribution
is rejected. Replacing discovery clears that work.

| Condition at finalisation | Public treatment |
| --- | --- |
| Selection mismatch or rejected sweep start | No download attempt in this stage; a sweep start requires a plan |
| Final check unavailable | Planned publication still lacks a conclusive result |
| Contradicted guard | Suppress the disputed claim and withhold receipts, even when the guard was recorded first |
| Supported authority failure | Publication may be blocked or still unstarted at the deadline |
| Failed authority work without a supported diagnosis | Do not fetch. Do not claim the missing diagnosis. Account for unstarted work as incomplete unless an independent blocker justifies a skip |

Distinguish no references (needs evidence for their absence) from
delegated-only references (known selections but no managed downloads).
Check both sides of the discovery deadline. Recovery always requires
verified receipts, never just a plausible explanation of a stop.

If projecting or encoding a receipt fails, preserve supported findings
and mark the receipt unavailable. A decodable incomplete report is
preferable to losing the diagnostics. Do not catch unrelated formatting
or programming errors as receipt failures.

Bind a typed observation and its distinct origins together. Publication
does not accept routing metadata. Do not copy arbitrary keys from a
dictionary to stdout. Reject an impossible internal draft if satisfying
the wire rules would require inventing observations or rewriting work.
Missing output is never a pass.

## Candidate admission

The candidate is the proposed local CSV paired with the reviewed
policy. If both publication inputs are readable, parse them before
comparing each against its accepted Git blob. Otherwise still compare
the readable sibling, preserving an earlier policy parse error. Proven drift concludes input failure (exit 1)
even if the other pair is unavailable; absence alone is incomplete
(exit 2). Compare before applying the combined check.
Do not apply candidate admission to historical or remote feeds.

| First applicable condition | Offline validation and comparison | Live input and dependent stages |
|---|---|---|
| Confirmed publication byte drift | Not applicable | Failure; invalid-input skips |
| More than 1,024 distinct prefixes in the union | Reject | Incomplete; unreadable-input skips, no claim about conflicts |
| A row equals or is contained by one independent delegation | Reject | Failure; invalid-input skips |
| None of these, with valid available inputs | Admit | Continue; no conclusion about external authority |

An unreadable-input skip includes resource limits, not just file errors.
An attempt starts with input evaluation. Only an established invalid
pair or a fully checked valid one is conclusive. Neither an interruption
nor an unsupported size establishes compatibility. Admission precedes
network I/O and the advisory comparison. A disjoint delegation adds
one obligation. Equal canonical prefixes count once but still conflict.
An aggregate may contain multiple adjacent independent children.
Receivers check the skip evidence and independently derive scope from
accepted Git inputs before trusting positive results. A digest or
successful parse alone cannot establish authority.

The input codes `candidate-scope-limit` (incomplete) and
`candidate-delegation-conflict` (failure) describe the pair, not a
public prefix. Neither can coincide with a different stop in the
same sequential input evaluation. A reconstructed, bounded Git scope
disproves a size refusal for that revision. A scope without conflicting
rows also disproves a delegation refusal. Qualify contradicted details
without erasing unrelated evidence. Missing Git inputs are not proof
of a contradiction and never authorise recovery.

Require input work (expected, attempted, evaluated) of (1, 1, 0)
with incomplete execution for the limit, or (1, 1, 1) with complete
execution for a conflict. Require every dependent skip in the table;
unknown work cannot stand in for a skip. A skipped authority stage
has no discovery generation (zero). Without bounded Git obligations,
treat a conflict as unverified: the union might have exceeded the
limit before containment was inspected. Preserve the reported resource
refusal and independent findings.

## Execution

Each stage records `state`, `reason` and `work`. A complete stage needs a
null reason, positive scope, distinct identities, equal counts and explicit
finalisation. For known work, `0 <= evaluated <= attempted <= expected`.
Unknown `expected` is null with no attempts or evaluations. Conclusive
negatives are evaluations; timeouts and retries are not. A skipped stage
needs a corroborated reason and zero attempts. Use zero expected work only
for a proven empty scope. See the [decision table](adr/0009-execution-evidence.md#decision-table)
for interruption, blocked dependencies and stale revisions.

| Stage | Required evidence | Legitimate exception |
| --- | --- | --- |
| Input, both | One candidate and policy; both must match the same Git revision for publication | Invalid or mismatched input fails; unavailable evidence is incomplete. Both block dependants. |
| BGP, audit | One validated snapshot, including every returned row | Unavailable is incomplete. Continue independent work. |
| RPKI, audit | One result per distinct observed origin prefix, not per path or candidate | No observed routes: warning and skip. Unavailable BGP: blocked. |
| Authority, both | Union of candidate and delegated prefixes, up to 1,024; all applicable registration cells per prefix | Publication can stop before discovery if currency is lost. Partial discovery is not complete. |
| Feeds, audit | Every distinct selected URL, including applicable delegated scopes | No selected URLs after discovery or unavailable discovery without usable selections |
| Currency, publication | Current accepted revision at the required [checkpoints](adr/0011-publication-currency.md); public counts describe the latest guard | A different confirmed head supersedes. No answer is incomplete. |
| Publication | Every distinct managed URL from the final discovery; a pass requires full matching bodies in one sweep and final currency | Blocked authority, supersession or a warning for a proven empty managed set |

Resetting input discards all dependent work, even when the next input
uses the same identifier. Resetting currency invalidates discovery and
publication. The live scheduler instead starts a replacement guard in
one operation: it may keep downloads in progress, never committed
comparisons. Only a conclusive currency transition can record
supersession. Check the single `head` identity and reject contradictory
guard results, prior skips or an inconsistent URL plan before changing
either stage. A valid stop can retain historical work counts, not a
current publication verdict. Scope adoption can retire only a non-empty
proposal with no work started. Empty, active and terminal states,
including all skips, remain disputed until reset. A rejected scoped
plan or skip is not retirement, even with identical public counts. Reject that transition without changing either stage. Supersession
is terminal: withdrawing authority or publication evidence leaves a
stale skip, never a fresh opportunity to record work or diagnostics.

A BGP interruption requires a real diagnosis and one attempted,
unevaluated lookup. Receipt loss and report limits do not diagnose
an outage. Only the finaliser can issue the receipt-loss marker.
A scope mismatch cannot establish that no feed URLs were selected.

See [ADR 0016](adr/0016-publication-integrity.md) for the rediscovery
reserve and full-body rule. A 304 cannot stand in for bytes. A failed
download cannot complete a comparison using an earlier response.
The [final confirmation reserve](adr/0017-final-evidence-and-http.md)
limits downloads, not revision checks. Interim HTTP responses are not
evaluations. Unresolved equal-range reference conflicts are incomplete
authority evidence, not proof that a feed is absent.

For [publication scheduling](adr/0022-publication-scheduling.md),
distinguish a guard from a sweep start. A guard alone supplies no
body. A new sweep replaces all prior body evidence, including results
for unchanged URLs. A poll ending in a full match still requires a
separate final currency confirmation.

| Managed result | Receiver treatment |
| --- | --- |
| Complete matching first sweep | Eligible for recovery with all other checks, including final currency |
| Initial mismatch or negative HTTP result only | Publication incomplete; retain the supported observation |
| Refreshed complete negative sweep | Conclusive failure with final currency and corroborated sweep evidence |
| Refreshed negative in an incomplete handoff | Retain the observation; confirmation unverified |
| Replacement starts but does not finish | Incomplete; do not reuse the previous comparison |

Generation 2 is required for a conclusive managed publication failure.
The receiver must not promote an initial observation merely because
the child supplied exit 1. Keep the raw handoff separate from the
qualified issue summary. `publication-refresh-required` is a receiver
notice, not a new wire finding. Exit 2 bypasses the adapter's
conclusive session checks. Even a generation-2 negative then warrants
`publication-confirmation-unverified`. Render supported negative
details as `observed` in either case. Slow initial discovery can
consume the first download window. The refreshed selection must have
its own corroborated sweep, not necessarily a preceding download.
An unused guard neither proves rediscovery
nor discards an already completed refreshed comparison. Input errors,
authority failures, skips, empty managed sets and supersession follow
their own rules. No extra request is made by the receiver.

Discovery requires `0 <= managed_urls <= selected_urls <= 4096`. Audit
uses `selected_urls`; publication uses `managed_urls`. Changing the
selection invalidates old work. Findings carry `stage`, `severity`,
`code` and optionally a canonical public `prefix`. A code is 1-63 lowercase
ASCII letters, digits or hyphens starting with a letter. No remote text,
URLs or credentials. Only approved authority notes are informational.
Findings never count as work; a warning is never recovery.

## Authority scope

For either mode, establish the required identities from the input before
evaluating the discovery plan. Count the distinct union of parsed networks
and policy delegations, not CSV lines, addresses, registry cells or
requests. Completion requires exact identity agreement, including after
rediscovery. Unknown input scope is not an empty scope.

Both CI receivers independently read the event commit's `geofeed.csv` and
`geofeed-policy.json`. For a pass, require:

```text
1 <= required <= 1024
authority.expected == authority.attempted == authority.evaluated == required
```

The three counts live under `stages.authority.work`. The adapter also
checks the checkout against the event blobs before and after the child.
Apply [policy corroboration](adr/0018-policy-obligations.md) to each
report separately. With no independent delegation, selected and managed
counts must agree. With both managed and delegated work, a clean pass
requires both classes. Neither prefix counts nor delegation counts
determine the exact number of URLs. Check the address capacity of
each class and the 4,096 selection budget before URL grouping. A
single delegated URL can consume several selection slots.
Both receivers reject a pass or warning if corroboration fails. Negative reports
retain their findings without requiring successful discovery. Never infer the
required number from the other report. Input failures and justified skips
are not successes. Preserve them as such. Do not equate changing URL or
route totals between modes. As [ADR 0015](adr/0015-authority-scope.md)
explains, the producer checks identities; receivers cannot detect an
equal-sized substitution from counts alone. V4 also requires the
following relationships.

## Execution receipts

Sort the union of candidates and delegations by IP version, numeric
network address and prefix length. Index from zero. For each prefix,
cut at all intersecting delegation boundaries, retaining adjacent
delegations as separate ranges. Order partitions by address. Up to
128 non-overlapping delegations yield at most 257 partitions per
query. An explicit row inside a delegation is a conflict, not evidence
that the child is managed. A delegated subrange does not change the
classification of its managed siblings.

Check the complete registration cells in each partition before
committing a prefix's selections. Count the raw selection limit before
collapsing equivalent relationships. Reject a recovery claim if a
URL group is both managed and delegated. A successful group in one
partition cannot excuse missing coverage in another.

Use canonical padded Base64 for the binary fields in `packed-v1`.
Reject trailing data, non-zero unused bits, unsupported values and
non-canonical representations. Never serialise a URL, private work
identifier, query string or credential. Group numbers are local to
one discovery, not stable names across modes or generations.

| Receipt field | Meaning |
| --- | --- |
| `encoding` | Exactly `packed-v1` |
| `generation` | Discovery generation. A new selection replaces the old selection and all dependent results. |
| `authority` | One disposition byte per canonical required prefix for a planned discovery |
| `selections` | Strictly increasing unsigned 32-bit big-endian records. From most significant to least: 10 bits prefix index, 9 partition index, 12 group index, 1 delegated flag. |
| `groups` | One four-bit disposition per distinct URL in group order. High nibble first; unused low nibble must be zero. |
| `absent_sha256` | SHA-256 of distinct unselected partition coordinates in ascending order, each a pair of unsigned 16-bit big-endian prefix and partition indices |
| `observed_sha256` | Commitment to distinct observed origin prefixes |
| `rpki_sha256` | Separate commitment to distinct origins with conclusive RPKI evaluations |

Sort groups by their lists of (prefix index, partition index,
delegated flag) in lexicographic order, then by disposition. Use
consecutive indices starting at zero. Repeated identical references
within one partition occupy one record per group. Identical incidence
lists are possible for distinct URLs. Reject duplicate records,
orphan groups and indices outside the actual scope, even if the
number fits its bit field.

Disposition codes: 0 unattempted, 1 attempted but inconclusive,
2 complete, 3 failure, 4 warning, 5 excluded. Only 2, 3 and 4 are
conclusive evaluations. Exclusion cannot discharge an authority
obligation. A delegated-only group has no managed byte comparison.

Retain the private results of input, BGP and currency work as well
as iterative work until projection. An explicit failure or warning
without its stage's corresponding diagnostic cannot establish a pass.
If that contradiction is present in private work, projection emits
`incomplete` (exit 2), null receipts and the receipt-unavailable marker
described below. Keep other supported failures; do not invent a missing
diagnostic. The adapter and publisher must not recover from that
fallback. If the contradiction is visible in supplied packed receipts,
both receivers reject the report, even with another stage's limit marker.
For packed authority and group dispositions, a limit marker cannot
replace the required representative of a failure or warning.

A missing-reference finding for a named query requires room for an
unselected cell of the relevant policy class. For instance, a managed
/32 with a selected group cannot also lack a reference. A /31 with
one group could. Do not let a contradicted absence discredit an
independently supported feed failure. Opaque labels cannot establish
an exact cell identity. Invalid partition evidence on one prefix
does not remove the capacity checks on other prefixes.

Use lower-case hexadecimal SHA-256. For each route commitment sort
the distinct networks using the prefix order above, then concatenate
canonical ASCII CIDRs each followed by a single LF. Do not hash path
counts, JSON, the CSV or a copy of the other set. On complete RPKI
work both commitments must match. A missing snapshot is different
from the digest of an empty set.

## Recognised diagnostics

First check **what can emit the code**, then **which recorded work
could support it**. A well-formed code, matching work totals and a
matching exit status are not sufficient. The adapter and publisher
must apply these checks independently to their own inputs.

| Source | Permitted interpretation | Counterexample |
| --- | --- | --- |
| Local parsing | Fatal input errors stop admission; resource limits leave it incomplete. Advisories follow successful admission. | A fetched CSV failure on local input |
| Selected body | A fatal `fetched-` CSV error fails the fetch. A parser limit interrupts it. | An invalid prefix as a warning |
| Managed body | A fatal `managed-` CSV error is a failure. A diagnostic limit after proven divergence can accompany the mismatch as a warning. | A limit asserted as a conclusive parse failure |
| Line endings | LF-only warnings need an independently published body. A CRLF requirement needs a managed one. | Charging a managed parser error to a delegated-only group |
| Registry note | The unsigned-discovery notice describes the operation. Binding and lease notes concern registrations. | Attaching a valid candidate prefix to the operation-wide notice |
| Request | A transport interruption belongs to an operation capable of making that request. | A DNS timeout as a parser warning |
| Deadline | Distinguish an interruption from a diagnostic warning after a conclusive byte comparison. | A post-comparison warning with no supporting mismatch or permitted detail loss |

Check the **whole group**, not just the label on a finding. Treat a
URL used by any managed reference as managed for line endings.
Check an aggregate and delegated child separately. Test a named
subject, a forbidden subject, a genuinely opaque claim and a spare
eligible group. Never infer a common identity from redaction.

Omitting optional information is not the same as making an impossible
claim. Mutate a single notice in either or both otherwise passing
reports. Check the exit and adapter, then independently submit the
altered wire examples to the publisher with a simulated issue client.
No malformed claim may authorise closure. Retain positive controls.

Recognise exact codes and supported transformations, not every string
sharing a stem. Existing rules for unknown v4 extensions still apply.
A syntactically valid extension cannot establish missing work, grant
a skip or act as proof of an external observation.

### One operation, one interruption

Distinguish **separate attempts** from different explanations of how
the **same attempt** stopped. A DNS failure and a TLS failure can
describe two requests but cannot both terminate one lookup. Keep
the evidence for other work. Deduplicate repeated messages and do not
count an overall deadline or a retention marker as a second lookup.

| Operation | Identity to check | Important distinction |
| --- | --- | --- |
| Snapshot | One audit BGP observation | No response is not an empty table |
| Origin | One distinct observed route | A single interruption differs from two compatible invalidity reasons |
| Registration | One initial ASN lookup, then one query per required prefix | Earlier cells can have conclusive diagnoses before the query stops |
| Revision | Latest guard in the publication report | Do not combine it with an earlier guard or the separate sweep-start exchange |
| Download | URL group, not the finding's prefix alone | Different groups can serve the same prefix |

Within one named registration query the most-specific span covering
the entire prefix is unique. If it needs a lease check, discovery
reuses that result. Spare registration cells do not permit another
covering-lease answer. Invalid, no route, missing IRR evidence and
unavailability are alternatives, not cumulative reasons. IRR support
can coexist with a missing reference: authorisation precedes selection.
A narrower third-party child can independently fail to cover the row.
An empty audit snapshot cannot demonstrate a NotFound observation.
Publication does not expose its private routing snapshot.

In an audit, `lease-no-irr` requires an eligible observed route
with a NotFound result. The audit reuses conclusive RPKI answers.
If complete work with matching receipts reports no NotFound and
there is no relevant loss of RPKI detail, dispute this lease claim.
For a named query, a disjoint or opposite-family NotFound cannot
support it. An established complete set of observed identities
without a covering route rules it out even after an interruption.
A failure to obtain a result is not cached: the later lease check
can succeed after an interruption. Do not apply the cache inference
to missing receipts or invent an individual route from the digests.

An exact observed route fits every covering lease for the query.
It excludes `lease-no-route` even if the first lookup timed out.
An established exact invalid result also excludes both `lease-no-irr`
and IRR fallback. A less-specific route may extend outside the lease;
do not infer eligibility merely from containment.

Use named and redacted examples, vary the number of pending queries,
and test both orders. A missing public label alone does not establish
one shared identity. Do not infer a private registrant, URL, or
unreported route from a commitment.

Redaction does not create work. Zero attempted registrations exclude
both the binding and IRR notes, even without receipts. An interrupted
query may have already earned either note. Rule out individually
impossible contributors before looking for competing answers.
For hidden managed queries, count distinct **eligible** results.
One failed query plus one successful query cannot explain two
different lease denials. A denial needs a failed or interrupted
query; an unavailable lease check needs an interrupted one.
If every established observed route is conclusively invalid, a
loss marker cannot supply a NotFound even for a hidden query.

Apply the attempt bound across registration roles, not once per
code. A denial for A and a binding note for B require at least two
attempted queries, even without receipts. Earlier cell evidence and
a later interruption on A can use the same query. Exclude the ASN
lookup, aggregate collision, signature notice, retention markers and
unattributed stage deadlines from this demand.

For a hidden `lease-no-irr` claim, check whether any eligible hidden
managed query could have a covering NotFound. A route covering only
a successful query is not evidence for a denial on a different one.
Do not reveal the candidate identities, or infer disjointness from
missing scope or incomplete routing identities.

For a **completed** registration query, a WHOIS binding note or a
missing RDAP media type requires a selection recorded for that query.
A selection on another prefix does not count. An interrupted query
can emit either note before committing its selections. Do not infer
absence from missing receipts or apply this rule to IRR support:
lease authorisation can succeed even when no reference is found.

An interrupted selection still needs one address that reached
selection. Compatible selection notes may share it. For example,
on one managed /32 a lease denial and a binding note compete for
the same address. Dispute both, retaining independent evidence.
A /31 may have room for both. Check each possible policy partition;
do not charge a committed selection twice or infer a hidden address
count without accepted scope. Require one assignment satisfying
eligibility, attempts and remaining addresses together. A failed
query cannot lend addresses to an interrupted one. If the bounded
search cannot decide, mark unresolved claims unverified.

Without shared receipts, if every named query and every possible
additional hidden contributor can have separate attempts, resolve
local address conflicts separately within the same search budget.
Hidden claims must still fit eligible slots. For receiptless URL work,
apply managed capacity to CRLF failures **within** the assignment of
all failed fetches. Two competing CRLF claims and an HTTP failure
dispute all three on one managed fetch. With a second evaluated,
unmanaged fetch the HTTP failure can stand. Apply the same rule
to LF warnings: each distinct named owner in a proposed subset needs
a delegated-only body. An opaque LF warning can share one. Do not
pre-remove a collectively impossible set before checking smaller
conflicts with early failures.
IRR support needs a managed address. It may share a leased miss
or a managed selection, but not an owned miss or delegated selection.
On a complete or warning query there was no interruption or leased
miss: require a committed managed selection for that support even
when the receipt is anonymous. Do not assign names to hidden queries.
When no anonymous receipt or attempt pressure connects a supported
name to that search, retain its evidence even on exhaustion.

Apply the attempted and pending bounds even when policy evidence is
unavailable. Do not invent a classification for an unknown scope.
If the available work can support the named and hidden queries
independently, a conflict in one set cannot suppress the other.
Reserve bounded search for genuinely competing claims. Exhaustion
means unresolved attribution, not a proven contradiction.

Two limits can interact. Nine transport stops with only one pending
query cannot require nine additional attempts from unrelated queries.
Test the same diagnoses with another pending slot: that can make the
attempt bound relevant. Vary both counts independently.

Missing policy prevents binding a receipt index to an accepted
prefix. It does not erase the recorded outcomes. In particular, a
media-type warning needs an interrupted query or a selection on
a query that could have warned. A selection on a clean completion
and a failure with no selection do not supply that combination.
Test these cases with the policy, without it and without receipts.
Never use anonymous support to authorise recovery.

For each occupied query, each committed selection consumes an address
on its assigned receipt. Charge the managed and delegated selections
against their respective capacities when known, otherwise against
the named prefix width. Without policy, a hidden query has no known
width but still consumes a distinct receipt. Do not deduct bound
selections twice. Remove individually impossible bound claims before
checking competition for a query. For example, a /32 cannot explain an owned miss
on a receipt with one selection; a /31 can. Never let that impossible
/32 discredit a second, feasible claim for the same receipt. When
capacity can affect the answer, match whole query groups to receipts
before deciding conflicts. Never enumerate address ranges. Check the fixed names before and
during opaque placement. With enough attempts and an exclusive
receipt, a supported name is independent of unrelated search. Remove
individually impossible named claims before the subset search. A
name with more fitting receipts than potential competitors cannot
lose its last receipt to them. For small named-only cohorts, look
for a distinct receipt per name that can serve all its locally feasible
subsets. If this fails, use the remaining budget for joint search.
Incomplete searches may still withhold otherwise valid detail.

For bounded searches, group indistinguishable redacted claims by
their role and which results could support them. Keep the original
diagnoses. Two different stops still require two pending queries;
two compatible notes can share a contributor. A repeated copy of
one finding is not a new claim. Apply these rules with bound,
anonymous and missing receipts. Test a burst of stops alongside an
independent denial, reversing the order and varying pending capacity.

Before searching, check whether adding a claim can make an otherwise
feasible assignment impossible. For example, a set of interruptions
can use only pending queries. Alternative explanations
for those interruptions cannot occupy a completed failure. Count
distinct named contributors once; consider all compatible constraints
on the same name. A spare eligible receipt can establish independence.
Not finding a spare does not establish a contradiction. Keep a
bounded search for the remaining competing claims.

Apply the same test with policy-bound receipts. For example, a
conflict between lease answers on a managed query cannot displace
interruptions supported by separate delegated queries. Without
receipts, eligible prefixes alone do not prove enough attempts:
repeat the test with one fewer attempted query.

An occupied query is not necessarily unavailable. An ordinary
transport interruption may follow earlier compatible evidence on
the same query. With 16 such interruptions and a prior lease
diagnosis, 16 attempted queries can be sufficient, provided that
all 16 could have stopped and the lease has an eligible contributor.
Fifteen attempts cannot explain all 16 stops. Check attempt and
pending capacity even when the earlier finding needs no new query.

When receipt and accepted prefix counts differ, recovery is already
blocked. A receipt position no longer identifies a trusted prefix.
Both constraints still apply to public detail: require a **common
assignment** of retained diagnoses to eligible queries and anonymous
receipts. A separate witness for each constraint is insufficient.
For example, a managed denial and a delegated miss on disjoint
queries need two negative or interrupted contributors. One failed
receipt and one clean completion cannot support both. Compare an
aggregate with both policy classes: a common query can be possible.
Do not claim which private query supplied an anonymous result.

For anonymous receipts, test whether a whole group fits before
checking smaller sets. Every subset of a feasible group also fits.
When it does not fit, isolate a minimal conflict: removing any one
contributor would make that conflict feasible. Check alternatives
that could reveal other conflicts. Interchangeable claims still
count separately when they need distinct attempts.

Keep the limits of 256 subsets and 4,096 placement probes per
registration assessment. An unfinished search is not proof of a
minimal conflict. Withhold unresolved details without treating
them as failures or removing established independent evidence.

## Terminal diagnostic compatibility

A terminal claim describes how a particular operation ended. Check
the retained claims together, using only this report's generation.
Do not treat a second diagnostic as a second attempt. Deduplicate
identical rows first. None of these checks permits a new skip.

| Operation and evidence | Positive control | Impossible claim |
| --- | --- | --- |
| One input evaluation, including both accepted blobs in publication mode | One decisive input stop with the required downstream skips | Two different parse or revision stops from a path that exits at the first decisive exception |
| One prefix query and policy class | One selection and one managed miss in a /31 | One selection and two mutually exclusive managed denials in that /31 |
| One fetch per selected group in the audit | Two failures supported by different eligible groups | HTTP failure and a parse failure that both require the same single group |
| One managed group per final publication sweep | Byte mismatch plus a warning if subsequent diagnostics were interrupted | A non-200 status and a 200 body mismatch for the only failed group |

For recognised unreadable inputs, require one attempted input and
zero evaluations. Verify explicit unreadable-input skips, not merely
missing downstream work. A separate deadline interruption need not
be an input refusal. Neither a limit marker nor a repeated identical
finding is a second input decision. A recognised fatal parser error
cannot be a warning on a successful input. Local CSV warnings are
emitted only after parsing, revision checks and admission all return.
If the input stopped earlier, do not present a parser warning as fact.

For registration, a cell that stops at authorisation cannot reach
reference selection. Charge distinct exclusive stops against the
addresses remaining after selections, separately for managed and
delegated partitions. Count each query independently, even for
overlapping prefixes. A selection can carry several supplementary
notes. Spare addresses are an upper bound, not proof of cell layout.
The prefix still bounds the number of cells if projection failed.
Do not spend that capacity on a denial already excluded by the
prefix disposition, or let it displace a supported warning.

Before aggregation, determine missing-reference evidence separately
for each cell. Use the registrant of its most-specific registration,
not the last ancestor searched or a previous lease result. An owned
cell can lose its reference while a neighbouring leased cell fails
authorisation. Preserve both findings against the query prefix.
Mirror the two halves and reverse the input order: neither operation
should change the diagnoses or trigger extra lease checks. Packed
receipts cannot reconstruct individual registrants.

For URLs, a single reference can serve several prefixes. Each
distinct terminal failure needs its own eligible failed group, but
not every failed group needs a different retained message. When a
public prefix is known, use the accepted order and the selection
records to constrain eligibility. Three failed groups are insufficient
for two claims restricted to the same one, even if the other two
groups are unused. Do not guess hidden identities or transfer work
from an earlier sweep. Qualify disputed details without erasing an
independently supported sibling. A shared feed can have multiple
delegated scope warnings: each reference has its own in-scope check
after parsing the common body. Diagnostics never authorise recovery.
An interrupted fetch requires an attempted, unevaluated group.
An interruption on B cannot explain a timeout attributed to A if
only A returned an HTTP error. Do not charge a stage-wide interruption
or a retention marker as another fetch.
Classify by operation, not a list of known transport errors. A
DNS or TLS failure stops before parsing; a deadline can also occur
after the parse, during a delegated scope check. Test both with the
same warning, then supply a spare eligible group. Distinguish a
stage-wide selection error from a finding about one public prefix.
The selection guard runs **before** the first fetch. Its failure
cannot explain a partial set of attempted downloads.

Use a single assignment for claims about the same set of URLs.
For example, if two delegated warnings each need a different body,
a DNS timeout cannot use either of those two attempts. A third
eligible attempt could explain it. Conversely, several delegated
warnings can share one parsed body. A named deadline and an ordinary
parse warning can share a fetch only when their owner labels agree.
Sharing is optional. A separate warning-bearing group can support
the warning even if two interruptions compete for the only pending
group. Check this in both finding orders.
When testing whether a warning has separate support, use the
**original** demands. Hiding a disputed timeout must not release a
slot for a second warning. Cross two warning owners with a pending
and a warning-bearing group, including independent timeouts.
Check which claims survive as well as the overall decision. If the
available evidence cannot resolve attribution, withhold the detail
rather than reporting a guessed assignment.
The shared-body search is bounded. It can leave an ambiguous set
unverified without establishing that all assignments are impossible.
Divide the search allowance before inspecting disconnected sets of
claims. A difficult assignment must not consume the allowance for
an unrelated set. Test both input orders at the exhaustion boundary.
For small mixed conflicts, ask whether adding a claim makes some
otherwise feasible subset impossible. This identifies every party
to an overlapping contradiction, not just the first conflict found.
Do not blame a delegated warning merely because it uses a group
that another claim also needs. One parsed body can support both.

For publication, assign all the claims to the **same** final sweep.
Suppose group A mismatched, B has a diagnostic parse warning, and
one anonymous HTTP error is reported. With no third group this is
impossible: the HTTP error cannot move from B to A between checks.
An anonymous warning or one on A can share A's mismatch. A warning
label that cannot identify one failed group is unverified; do not
pick a convenient group. When receipts are unavailable, use only
provable bounds such as the number of conclusive evaluations.
The producer records proven divergence before reporting problems
with diagnostic parsing. Without a mismatch or a publication detail
loss marker, capacity for another failed response is not evidence
of that prerequisite. The mismatch itself must have an eligible failed
response. Distinguish an impossible owner from a joint conflict over
an eligible response: the latter does not erase an independently
supported warning. A marker never establishes a byte mismatch.

The [assignment oracle](../tests/reference/terminal_findings.py) tries
every assignment in small examples. The
[handoff tests](../tests/properties/test_terminal_findings.py) check
the adapter, publisher decision and exact simulated issue details.
Test feasible alternatives too: a blanket refusal is not a fix.

## Routing snapshot

Use the [RIPEstat BGP state](https://stat.ripe.net/docs/data-api/api-endpoints/bgp-state)
response for the expected ASN. Check its envelope and every path before
filtering on terminal origin. Keep independently constructed wire tests
separate from the production decoder.

| Field | Source and check |
| --- | --- |
| `scope` | Exactly `ripe-ris-bgp-state` |
| `snapshot_at` | Snapshot time from RIPEstat, normalised to UTC |
| `evaluated_at` | UTC when the producer assessed the observation. Check against trusted execution timing, not just the other field. |
| `snapshot_rows` | Complete returned row count, equal to the source's declared count, at most 30,000 |
| `collectors` | Distinct numeric collector IDs across **all** rows. Zero iff no rows; at most the smaller of 1,000 and the row count. The parser permits one to three digits. |
| `matching_paths` | Matching terminal origins, at most the snapshot row count |
| `prefixes` | Distinct matching prefixes, at most matching paths. Both counts must be zero together or positive together. This is the RPKI scope. |

Use canonical UTC timestamps ending in `Z`. Snapshot age at evaluation
must be between -300 and 43,200 seconds inclusive. Collector count can
exceed matching paths: non-matching paths still identify collectors.
Do not apply the age limit against the end of publication polling.

Count distinct public prefixes named in RPKI failures, not messages.
One evaluated route can fail both origin and maximum length checks;
it cannot support two different failing prefix labels. When named
failures account for every evaluated route, recompute their commitment
and require an exact match. A digest alone cannot prove individual
membership when the names describe only part of the evaluated set.

### Route diagnostic consistency

The identity is a distinct observed origin prefix in one audit of one
origin, not an address, path, candidate row, adjacent range or earlier
observation. An attempt starts a lookup. Only a conclusive, corroborated
result counts towards evaluated work. Unavailability is not NotFound.
The [routing table](adr/0002-independent-validation-and-publication.md#clarification-corroborating-route-evidence)
explains the underlying payload checks.

| Evidence for one route | Treatment |
| --- | --- |
| NotFound alone | One negative evaluation: no covering payload |
| Invalid ASN, invalid length, or both | One negative evaluation: covering payloads, no match. Keep each supported reason once. |
| NotFound plus either invalidity | Contradiction. Do not select a winner, assert both or permit recovery. |
| Repeated identical reason | No additional evidence, work or public detail |
| Different routes | Assess separately. Do not discard a supported sibling because another route is disputed. |
| Missing public label | Apply only provable bounds. Absence of a label is not a common identity. |

**What can be corroborated.** A finding never advances work.
When named failures and distinct named interruptions together account
for the whole observed set, check the observation commitment too. For
example, failing A and timing out on C cannot describe a complete
two-route observation committed to A and B. A conclusive commitment
to A can still support that sibling. Conversely, if the named set
matches the **entire evaluated set** in both size and digest, none
of those routes can also be interrupted. A partial set does not
establish membership. Do not search for unreported identities.

Assess the original claims, not a list edited as conflicts are found.
For each commitment check complete cohorts of names, singletons and
a cohort one name short completed by one other reported name. Include
the confirmed evaluated set plus one candidate for the observation.
Check each named singleton, the named failures, the named interruptions
and their union independently of the reported sizes. A matching
commitment establishes that set. If its size contradicts the reported
count, the report cannot support recovery. For example, a digest of
A alone cannot describe two evaluations even if the observed digest
is identical. Unknown evaluations cannot displace specific observed
names. Reserve named failures and interruptions against each other.
Dispute a name claimed on both sides without consuming an extra
slot or displacing a sibling. Use one incomplete RPKI heading for the
contradiction and retain supported diagnoses as details.
A mismatch disproves an individual only
if every other required member is established. Observed does not mean
attempted. Use a linear number of probes in the bounded list of names;
do not enumerate arbitrary subsets. Larger partial sets can hide
substitutions.

Disputing an evaluated route does not free its slot for another
diagnosis. A hidden failure may share a compatible, undisputed result
or use remaining capacity. Charge pending work separately, after
excluding disproved interruptions. If A and B are proven evaluated
and one other lookup was interrupted, timeouts naming A and B are
disputed. An unlabelled timeout can still be supported.
If every named evaluation reports NotFound and an unlabelled
invalidity fits nowhere, every named result is a possible party to
the conflict. Qualify the competing claims together. Do not simply
prefer named claims. Conversely, when A alone is disputed, exclude
its capacity and retain a compatible diagnosis independently
supported by B.

**Producer.** Before crediting a route, distinguish the observed
set, the declared plan, the attempted identities and the results.
Every present plan must name exactly the observed routes. A missing
plan cannot carry attempts. An attempt must belong to the plan and
each conclusive result must have its own attempt. Reordering and
duplicate observations do not change the obligation. A deadline may
leave planned work untouched; it cannot change which routes were due.

If B was observed but C was planned instead, a timeout on C is
not evidence of an attempt on B. Even an untouched substitution
invalidates the receipts. Report incomplete work, exclude unsupported
claims and preserve corroborated results on observed siblings.
An attempt outside the plan or a result without an attempt also
invalidates receipts, even if the rejected identity never enters
the work counts. On frozen partial and completed stages, direct
`evaluate` now follows the same replay rules as a result batch
instead of always raising on completion. Check the API's input
shape **before** testing for replay. Direct evaluation supplies a
disposition only. A batch must always supply a complete diagnosis:
no codes for success, at least one compatible failure code for a
negative result, or exactly one distinct interruption code for
an inconclusive lookup. An empty negative batch is not a replay.
A valid submission with the same disposition and no new reasons
is harmless. Extra reasons, new work or a conflicting result cannot
extend execution or leave receipts valid.

Require a private route identity for a lookup diagnosis before
redacting its public label. A stage deadline can explain interrupted
work even before the first attempt. It cannot explain a completed
stage. Check for missing RPKI evidence after excluding unsupported
diagnoses, so a discarded timeout cannot hide the absence of work.

Apply the same admission rules to direct and batched results. Only
a valid or conclusively negative lookup counts as an evaluation.
The generic warning disposition is not a route result. A recognised
code for another operation, such as `feed-http-status`, cannot be
reused as a lookup interruption. Keep unknown extension codes distinct
from incompatible reserved codes. Verify private support again when
finalising the detached draft. Missing contributors cannot support
a diagnosis, even if the counts would otherwise permit it.
Check the reverse direction before fitting the wire report: a
retained contributor must still have its finding. A redacted
failure needs a route that supplied that particular diagnosis.
Legitimate collection limits remove the corresponding contributor
with the detail. Subsequent wire fitting has its own loss markers.

The v4 extension `http-timeout` requires pending work, but does not
identify a specific stopping operation. It can accompany a recognised
stop. In contrast, `dns-timeout` and `connect-unavailable` name two
different stops and cannot both describe one lookup.

**Route ownership.** Take route identities by value at admission.
Freezing a collection does not freeze a caller's network objects.
Change the caller's address both before and after snapshotting:
the original work, diagnoses and commitments must not follow it.
Include equal but distinct inputs and a same-hash substitution.
Reject IPv6 zone identifiers rather than stripping them. Determine
redaction from the admitted network, not the caller's cached broadcast
address. This assumes valid network values and an intact Python
runtime, including shared standard-library objects.

**Detached draft.** At snapshot time, bind the retained route
evidence to its original immutable values. Compare by value before
normalising work or fitting the wire report. Replacing evaluated A
with attempted but pending B preserves counts and cannot be detected
by subset checks alone. A mismatch prevents receipt issuance, even
when a surviving contributor still supports the public diagnosis.
Preserve supported siblings. An equal copy is not a mismatch.
Recompute the missing-evidence marker from surviving work, not from
the original findings. Losing the last attempt can require a new
marker even when the unsupported timeout was the only diagnosis.

The binding is private, not a new v4 field or a signature. It cannot
detect a consistent fabrication of both the original and the draft,
or prove that the producer observed a truthful response.

Compare this with an exact plan where B really timed out: retain
the partial receipts and the attempt on B. Receivers see aggregate
counts and commitments for observations and evaluations, not a list
of attempted identities. They cannot reconstruct this distinction
from the commitments alone.

Check compatibility before retention. An incompatible
initial diagnosis leaves only an attempt. Replaying a well-formed
result with no new reasons must not change output. This includes
either original batch after two compatible batches were combined.
The live loop records one interruption code per lookup. If several
distinct interruption codes are supplied for one route, the producer
cannot retain exact replay membership in that one-code budget. Mark
receipts unavailable at that point, not on a subsequent replay.
After finalisation a new diagnosis cannot augment or rewrite
execution. Preserve counts, withhold incompatible claims and use
the unavailable-receipts fallback if prior work is disputed. The
producer emits `rpki-finding-contradiction` as an incomplete marker.

**Receivers.** For otherwise well-formed negative reports the adapter
forwards the checked record, flags disputed detail and retains valid
siblings. It withholds disputed route JSON from its own stdout. This
does not make the machine handoff confidential.
The publisher must repeat the check itself, including when Git
obligations are unavailable. Disputed labels are not public facts.
Keep a simultaneous authority mismatch visible. A route-specific
interruption needs an attempted but unevaluated lookup, even if its
label was redacted. A stage deadline can stop scheduling before an
attempt. Do not count limit markers or a stage stop as route claims.

**Checks.** Exercise the [route controls](../tests/properties/test_route_findings.py)
against the [independent assignment model](../tests/reference/route_findings.py).
Use a mixed ASN/length failure as a positive control and add NotFound
to that same route as the negative. Check both the adapter's diagnostic
and the mock publisher payload, including a second supported route.

No diagnostic combination permits skipping a lookup. A consistent
report does not prove the external lookup occurred.

### Attempt timing

The adapter allows two seconds of clock skew around the child invocation.
The publisher independently requires evaluation between `run_started_at`
and its current check, inclusive. Reject a start more than two seconds
before `created_at`; small inversions have occurred on reruns. A rerun can
start much later than creation. Recheck currency before any issue write.

## Receiver assessment

Verify the **same report twice across the trust boundary**, not twice
while deciding a single response. The workflow adapter checks the
unstamped line against the child exit, event revision and accepted
inputs. The publisher receives the stamped line and must repeat
verification using its own trusted context. Neither receiver may
reuse an earlier approval or the other report's discovery snapshot.

Decoding establishes wire and execution consistency, not permission
to recover. Within one receiver, derive the applicable receipt
relationships and qualify the findings once per report and scope.
Use that assessment for the decision and any rendered detail.
After a scope rejection the adapter reads Git again for diagnostics.
If the available inputs changed, assess that new context separately
for the log only. It cannot reverse the rejection or supply a job output.
Keep missing scope, disputed evidence and insufficient proof
distinct. Never promote an incomplete report because it contains
a supported failure or because a renderer omitted disputed detail.

Test a clean pair, a warning pair and conflicting claims in either
or both reports. Compare the exact adapter output, retained details,
issue body and proposed mutation. Verify a later stale revision still
stops the write. Check that rendering does not repeat corroboration.

## Cross-layer checks

The [independent inventory](../tests/reference/diagnostics.py) describes
known v4 findings. It does not prohibit unknown extension codes. For a
new or changed path, compare these distinct questions:

| Boundary | Control | Discriminator |
| --- | --- | --- |
| [Candidate and policy](../tests/integration/test_cli.py) | Aggregate containing a delegated child | Explicit row inside that child; no network work |
| [Execution and finalisation](../tests/properties/test_receipt_consistency.py) | Complete work with diagnoses attached to the right identities | Exchange two identities without changing counts |
| [Wire and adapter](../tests/properties/test_guard_sensitivity.py) | Current invocation and matching exit | Change the evaluation timestamp or run binding |
| [Receiver and trusted inputs](../tests/properties/test_terminal_findings.py) | Eligible query for a redacted note | All queries publicly identified or none attempted |
| [Recovery and issue writer](../tests/properties/test_model_recovery.py) | Two complete passes in the current attempt | Reuse a prior output or lose currency before mutation |
| [Rediscovery](../tests/properties/test_receipt_compaction.py) | Fresh complete sweep and final confirmation | Reuse an earlier body or checkpoint |

Test code, severity, stage and subject together. Then test eligibility
against actual work. For example, an unlabelled binding note can be
consistent with a hidden registration. Redaction cannot introduce a
new registration to explain a note when none of the queries is hidden.
Check the same change in either mode and both together. Verify which
details survive and what the simulated writer would do. A blanket
refusal must fail the control.

Distinguish one unfinished attempt from several. With two attempted
registration queries and neither evaluated, an interruption can still
describe one query. In contrast, `rpki-evidence-missing` requires
positive observed scope and **no** attempted route, whereas
`rpki-finding-contradiction` requires at least one attempt.
Exercise both the general work predicate and these special cases.
An unfamiliar code is not reserved by a `managed-` or `fetched-`
prefix alone.

For admission regressions, run the offline validator through the
launcher. Exercise audit admission in the guarded test process with
transport construction blocked. An admitted sibling must reach that
boundary; a conflicting candidate must stop before it.

## Recovery and tests

Corroborate publication against the [parent's replies](adr/0021-execution-receipts.md#revision-checkpoints).
Successful generations are 1 for audit and 1 or 2 for publication.
Neither previous sweeps nor idle checks supply final-sweep work.
A parent-confirmed stop can report unknown input, superseded currency
and stale-revision skips for authority and publication. It cannot
authorise an issue write.

If projection cannot establish identity evidence, `receipts: null`
requires an explicit `receipt-evidence-unavailable` incomplete marker.
This fallback is not a successful evaluation. Preserve a decisive
failure even if optional details cannot fit. Distinguish an unsupported
prefix attribution from a verified failure on another prefix.
For example, a proven byte mismatch with unavailable receipts retains
the `publication-byte-mismatch` failure, adds the incomplete marker
and reports `incomplete` (exit 2), not `failure` (exit 1) or a pass.
Neither receiver may use that report to establish recovery.

Apply the same retention priorities when limiting the number of
findings and when fitting the wire budget. Protect a representative
of each non-informational stage/severity pair, skip prerequisites,
collision, receipt and limit markers. Losing actionable evidence
requires an incomplete marker. Compaction can explain lost detail;
it cannot justify a pass or change a delegated partition to managed.

Validate both handoffs independently. A report is not permission to write.
Only two current complete passes, one per mode, permit closure after the
publisher's run and revision checks. Supersession prevents mutation.
Malformed or missing evidence cannot establish recovery. A publication
failure does not erase an audit finding or vice versa.

Exercise the [reference model](adr/0020-independent-verification.md),
[independent stage cases](../tests/properties/test_completeness.py),
[receipt boundaries](../tests/properties/test_evidence_v4.py),
[skip compaction and byte mismatch](../tests/properties/test_receipt_compaction.py),
[observation cases](../tests/properties/test_evidence_v3.py),
[guard sensitivity](../tests/properties/test_guard_sensitivity.py),
[adapter handoffs](../tests/integration/test_live_report_handoff.py) and
[issue reconciliation](../tests/unit/test_issue_publisher.py). Include
valid controls, field omissions, boundary and correlated mutations and
the resulting mock issue payload. Aggregate evidence does not prove that
the remote data was true or that a compromised producer performed work.
