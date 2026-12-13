# Live evidence contract

The two operations emit separate v3 JSON reports. These are repository
rules, not limits imposed by an RFC, APNIC or RIPEstat. Execution answers
"what completed?"; the observations below answer "is that claim possible?".
Both tests are necessary. See [ADR 0012](adr/0012-evidence-integrity.md).

## Envelope

| Field | Source and admissible values | Missing or contradictory |
| --- | --- | --- |
| `version` | Integer 3 in both modes | Reject, including old versions |
| `mode` | Expected command: `audit` or `publication` | Reject a swapped result |
| `revision` | Full lower-case commit SHA matching this invocation. An unbound local audit may use null; never CI. | Cannot establish recovery |
| `outcome` | Derived from stages and findings. In order of precedence: superseded (3), incomplete (2), failure (1), warning (0), pass (0). | Reject disagreement, including with the child exit code |
| `stages` | Exactly the stages for the mode, below | Missing work cannot pass |
| `findings` | At most 100 bounded findings, including truncation markers | Lost actionable evidence is incomplete |
| `observations` | Routing snapshot below; empty object for publication or absent routing evidence | Cannot substitute an empty snapshot for unavailable evidence |
| `discovery` | Distinct URL counts from registry selections, or null if unknown | Unknown is not zero |

Require one compact ASCII JSON line of at most 32,768 characters plus LF
at the adapter. No duplicate JSON keys. Counts are non-negative integers,
never booleans, strings or floating-point values.

The child must not supply `run`. For handoff to the publisher the adapter
adds exactly `"run":{"id":123,"attempt":2}` (illustrative values) from
`GITHUB_RUN_ID` and `GITHUB_RUN_ATTEMPT`. Both are positive integers.
The publisher checks both reports against its **own** environment. The
same commit in a different run or attempt cannot establish recovery.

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

See [ADR 0016](adr/0016-publication-integrity.md) for the rediscovery
reserve and full-body rule. A 304 cannot stand in for bytes. A failed
download cannot complete a comparison using an earlier response.
The [final confirmation reserve](adr/0017-final-evidence-and-http.md)
limits downloads, not revision checks. Interim HTTP responses are not
evaluations. Unresolved equal-range reference conflicts are incomplete
authority evidence, not proof that a feed is absent.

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
equal-sized substitution from counts alone.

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

The adapter allows two seconds of clock skew around the child invocation.
The publisher independently requires evaluation between `run_started_at`
and its current check, inclusive. Reject a start more than two seconds
before `created_at`; small inversions have occurred on reruns. A rerun can
start much later than creation. Recheck currency before any issue write.

## Recovery and tests

Validate both handoffs independently. A report is not permission to write.
Only two current complete passes, one per mode, permit closure after the
publisher's run and revision checks. Supersession prevents mutation.
Malformed or missing evidence cannot establish recovery. A publication
failure does not erase an audit finding or vice versa.

Exercise [independent stage cases](../tests/properties/test_completeness.py),
[observation cases](../tests/properties/test_evidence_v3.py),
[guard sensitivity](../tests/properties/test_guard_sensitivity.py),
[adapter handoffs](../tests/integration/test_live_report_handoff.py) and
[issue reconciliation](../tests/unit/test_issue_publisher.py). Include
valid controls, field omissions, boundary and correlated mutations and
the resulting mock issue payload. Aggregate evidence does not prove that
the remote data was true or that a compromised producer performed work.
