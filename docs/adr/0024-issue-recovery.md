# ADR 0024: Bounded results and one fixed issue

Decision for the balanced migration. Trust the accepted implementation
to report its own work, not to grant itself GitHub permissions.
The old packed receipts could detect internal contradictions but could
not prove that a request occurred. Avoid a second implementation of
network decisions in the privileged process.

## Handoff

Each check returns one bounded ASCII JSON line. A URL or arbitrary
exception message is never a finding. Count actual distinct work before
redaction. Keep a conclusive negative even when other work is missing.
If one pending lookup has competing named and anonymous attributions,
withhold both and keep independent findings. Zero observed routes warns;
a missing observation is not zero. Findings never confer completion.

The site-free CI adapter bounds child runtime and output, checks the
process exit and fixed job scopes, and binds identity from Actions. Only
the publication parent can read the GitHub main reference with a token.
The child receives a narrow current/final query channel, not credentials
or runner file variables. This separates capabilities for trusted code;
a child process is not an OS sandbox against malicious accepted code.

## Issue writer

An independent permissions-free gate compares repository, ref and event
case-sensitively. Only the separate writer gets issue write access.
It uses a fixed GitHub API origin, validates the workflow and target
issue, and never searches for, creates or replaces a tracking issue.

- Two successful jobs, each clean, complete and bound to this revision,
  run and attempt, permit closure. Informational notices are not warnings.
- Warnings, failures, missing or malformed results require attention on
  a current run. Superseded runs must not request a change.
- Check run ordering and main currency again before PATCH. Never replay an
  uncertain write. Confirm by reading the intended issue. An unexpected
  marker, identity or state is a notification failure.
- The GitHub issue update and main ref are not an atomic transaction.
  Recheck after writing. A concurrent supersession requires inspection
  and a current run, not a compensating write from the older job.

If scheduling, credentials or the GitHub API fail, an issue may be stale.
Inspect Actions independently. Never treat the issue state as proof of
publication, route validity or geographic accuracy.
