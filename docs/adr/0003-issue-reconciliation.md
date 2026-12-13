# ADR 0003: Bounded GitHub issue reconciliation

Date: 2026-12-13

Status: Accepted. Extends [ADR 0002](0002-independent-validation-and-publication.md).
The publisher-only token assumption and anonymous CI publication reads
below are superseded by [ADR 0011](0011-publication-currency.md).
[ADR 0016](0016-publication-integrity.md) requires read-back for all
5xx mutation responses, independently of the retry policy for reads.

## Context

The [scheduled audit](https://github.com/daryll-swer/ip-geofeed/actions/runs/49035584344)
and publication check passed. Issue reconciliation failed. The old diagnostic
discarded both the GitHub operation and the HTTP status. The publisher used
anonymous main-ref reads alongside authenticated run and issue queries.
The evidence does not establish which endpoint failed or why.

## Decision

- Keep publication checks and network discovery separate from issue reporting.
  Only the trusted publisher uses the workflow token for API calls. Require
  HTTPS to the fixed GitHub API origin, no redirects, no ambient credentials
  and no token, URL, response body or raw header in diagnostics.
- Bound the publisher to 120 seconds. Retry only eligible reads, up to three
  attempts, respecting server delays. If a required wait does not fit, report
  incomplete. Log the operation, attempt, status when available and a safe
  classification. A permissions failure is not automatically a rate limit.
- Verify the current workflow run, attempt and main revision before writing.
  A partial or inconsistent page set cannot prove currency. Repeat the
  currency check after retry delays; a confirmed newer run supersedes this one.
  Read the workflow listing on both sides of the main-ref read. A
  newer run can start without changing the commit. A short sleep does
  not discharge a server delay; require elapsed monotonic time.
- Only reconcile a single marked bot issue. Confirm absence with a second
  list read before creating one. Re-select the issue after API backoff.
  Before sending the mutation, repeat selection after the currency
  check. Require unchanged identity and state (or continued absence).
  If the selection changed or the last read needed a retry pause,
  stop without sending the proposed write.
  Never resend an uncertain mutation. Read back immediately, then after
  one and two seconds if the new issue is absent or the old state persists.
  Stop on conflicting identity, unavailable evidence or budget exhaustion.
  Close only after complete, current recovery.
- Treat CRLF and LF as equivalent in GitHub issue bodies during discovery,
  comparison and write confirmation. A different line ending must not turn
  an existing tracker into a new one. Require the exact marker on the first
  line, the bot author and a non-PR issue. Do not trim whitespace, fold lone
  carriage returns or apply this rule to publication bytes.

## Consequences

Issue reporting can fail independently of an otherwise healthy audit.
Inspect the failed step, not just the workflow conclusion. For an uncertain
write, inspect open **and closed** bot issues before authorising another run.
Resolve competing markers explicitly. Do not create a replacement by hand or
rerun a superseded revision. A later trusted current run reconciles state.

An immediate listing did not confirm the newly created [test issue](https://github.com/daryll-swer/ip-geofeed/issues/5).
A later read did. Neither the delay nor its cause is guaranteed, so these
short waits are repository policy, not a GitHub consistency guarantee.

Serialisation and fresh reads reduce races but cannot make GitHub's separate
read and write calls atomic. A change after the respective last observation
may still be invisible. Extra reads cost time within the same budget.
Local publication verification still has unauthenticated read limits.
A healthy issue result does not prove personal notification delivery.

## References

- [GitHub REST API best practices](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api)
- [GitHub REST API rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)
- [Workflow runs API](https://docs.github.com/en/rest/actions/workflow-runs)
- [Issues API](https://docs.github.com/en/rest/issues/issues)
