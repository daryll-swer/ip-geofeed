# ADR 0003: Bounded GitHub issue reconciliation

Date: 2026-12-13

Status: Accepted. Extends [ADR 0002](0002-independent-validation-and-publication.md).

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
- Only reconcile a single marked bot issue. Do not repeat a mutation on
  timeout. Read back the intended state; if it cannot be confirmed, report
  incomplete. Close only after complete, current recovery.

## Consequences

Issue reporting can fail independently of an otherwise healthy audit.
Inspect the failed step, not just the workflow conclusion. For an uncertain
write, inspect open **and closed** bot issues before authorising another run.
Resolve competing markers explicitly. Do not create a replacement by hand or
rerun a superseded revision. A later trusted current run reconciles state.

Serialisation and fresh reads reduce races but cannot make GitHub's separate
read and write calls atomic. Publication verification still has unauthenticated
read limits. A healthy issue result does not prove personal notification delivery.

## References

- [GitHub REST API best practices](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api)
- [GitHub REST API rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)
- [Workflow runs API](https://docs.github.com/en/rest/actions/workflow-runs)
- [Issues API](https://docs.github.com/en/rest/issues/issues)
