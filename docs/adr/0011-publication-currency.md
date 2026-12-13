# ADR 0011: Read-only revision checks for trusted publication

Date: 2026-12-13

Status: Accepted. Revises the publication authentication assumption in
[ADR 0003](0003-issue-reconciliation.md). Issue permissions and the
[v2 evidence contract](0009-execution-evidence.md) are unchanged.
[ADR 0012](0012-evidence-integrity.md) subsequently replaced v2 with v3.
[ADR 0016](0016-publication-integrity.md) isolates the parent from site
packages at startup and separates polling cutoffs from currency checks.
[ADR 0021](0021-execution-receipts.md#revision-checkpoints) replaces
cumulative guard counting with discovery and sweep checkpoints.

## Context

The [first publication check](https://github.com/daryll-swer/ip-geofeed/actions/runs/49091480697/attempts/1)
failed on a public GitHub ref lookup before comparing any feed. Different
HTTP statuses produced the same finding. The [rerun](https://github.com/daryll-swer/ip-geofeed/actions/runs/49091480697/attempts/2)
passed on the same revision. Neither result identifies the original status
or proves throttling. The authenticated issue publisher worked in both runs.

## Decision

Use the existing live job's `contents: read` token for one operation: check
whether the canonical repository's `refs/heads/main` still points to the
event commit. Supply `GH_REF_TOKEN` only to the trusted `ci-live` step on
main pushes, schedules and manual runs. PRs run the audit only. Direct
operator verification remains anonymous. Never use it as a CI fallback.

GitHub [expression comparisons](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#operators)
ignore case. Require a separate case-sensitive check of the repository,
ref and event before the token-bearing live step. Repeat the context
checks in the adapter. No change to the separate issue job's permissions.

The [adapter](../../tools/live_checks.py) owns the credential. Launch the
audit and publication commands with allowlisted environments, without the
token or Actions output paths. Only publication inherits a [private socket](../../src/ip_geofeed/github/ref_channel.py)
for revision checks. It cannot select an HTTP operation, target, repository
or commit. Return a verdict, not response data. This avoids placing a
credential in the process fetching registry-selected URLs. It does not
sandbox hostile code running as the same OS user. Review trusted code and
workflow changes before merging.

Require a fresh, [fixed-origin read](../../src/ip_geofeed/github/currency.py) over HTTPS without redirects. Limit the ref
body to 64 KiB and validate the ref, commit type and full SHA. Each check
has at most 45 seconds, including retries and communication, and cannot
extend the remaining publication window. Allow at most three attempts.
Respect server delays; stop if the wait cannot fit. Do not infer throttling
from a 403 alone. These limits are repository policy.

Distinguish an ordinary check from final confirmation. Before accepting a
successful managed publication, the parent requires an initial positive
answer, at least one per managed URL and a distinct positive final answer.
Extra polling cannot replace final confirmation. A no-managed-URL warning
also needs final confirmation. A conclusive authority failure can stop
after the initial check. The 45-second limit applies to a lookup, not to
discovery or the age of that failure report.

The adapter checks cancellation around validation and handoff. It cannot
atomically retract a job output already written. Keep the publisher's
cancellation predicate and independent revision and run checks. The
protocol corroborates checkpoints, not what a malicious child did between
them. The private stream assumes one request and reply at a time. Extra
bytes can arrive in a later read; it is not a transport for untrusted
peers. It does not extend the public report schema.

## Consequences

An unavailable check is incomplete, not a mismatch. Never reuse a previous
positive answer, even after a byte match. A confirmed different head
supersedes the run. An API read cannot lock the branch. The independent
publisher still checks currency before writes and needs two current passing
reports for recovery.

Diagnose the failing job and operation first. Use status (or its absence),
attempt, throttle class and bounded reason codes. Do not log headers, raw
bodies or credentials. Inspect both current reports and the accepted revision.
If reverting, revert the workflow, adapter, reader and contracts together
through a reviewed PR. Never bypass a failed check with a fixed SHA.

## References

- [GitHub ref endpoint and permissions](https://docs.github.com/en/rest/git/refs#get-a-reference)
- [GitHub REST rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)
- [GitHub REST retry guidance](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api)
