# ADR 0024: Read-only registration monitoring

**Revised for the portable checker.** Supersedes the two-report issue
writer and automatic recovery decision. The old issue is historical.
Do not reopen, close or update it from the new workflows.

## Decision

The [validation workflow](../../.github/workflows/validate.yml) checks
proposed CSV bytes and runs offline regressions without requiring a live
registration. The [registration workflow](../../.github/workflows/live-audit.yml)
runs independently of publication. It uses the publishing repository and
its default branch, never the pull request head. Passing the expected URL
through the registry would make the comparison circular.

The registration workflow checks the exact ref in a prerequisite job
before checkout and before entering the shared cancellation group.
GitHub expression equality ignores case: a push to `release` must not
cancel a check of `Release`. Only an exact match sets the job output
that admits the registration check. The command also
validates the GitHub event, server and ref. All jobs use read-only contents
permissions. No persisted checkout credentials, issue writer, reports
passed between jobs or GitHub token for registry requests are required.

## Operator signal

The command writes a Markdown table to stdout. The Actions step copies it
to the job summary using Bash with pipeline failure propagation. Continue
through independent rows when one fails. Reserved diagnostic text and
parsed ranges are safe to present; arbitrary external responses are not.

- Exit 0: every listed prefix has an exact match.
- Exit 1: at least one missing, conflicting or different reference,
  without an incomplete lookup.
- Exit 2: a lookup or required input is incomplete or unusable. Preserve
  any conclusive failures in the output. An interrupted process is not
  evidence of recovery.

GitHub Actions supplies the run history and optional failure notifications.
There is no automatic remediation, acknowledgement or durable incident
queue. Check the current revision and schedule in Actions; a cancelled
or missing run cannot establish that the latest registrations match.
Roll back through a reviewed revert PR. Reinstating old workflow files
would restore write permissions and requires explicit review.
