# ADR 0010: Semantic GitHub Actions workflow contracts

Date: 2026-12-13

Status: Accepted. Replaces the whole-file workflow expectations in
[ADR 0005](0005-strict-verification.md).

## Decision

The earlier text snapshots rejected unreviewed executable changes but also
required editing a second copy for harmless formatting changes. Parse the
reviewed workflows as data and test their execution and privilege boundaries
in [workflow contracts](../../tests/contracts/test_workflows.py). Do not
derive expected commands or permissions from the files under test.

Require regular workflow files; reject symlinks at the file and both
repository directory levels. Use the hash-pinned [development dependency](../../requirements-dev.txt)
with safe, pure-Python YAML 1.2 processing. Treat `on` as a string. Reject
duplicate keys, aliases, merges, tags and multiple documents. Compare typed
values: a Boolean must not stand in for an integer. Permit comments, mapping
order and layout changes that preserve the reviewed values. Do not normalise
shell content or expressions.

## Review boundary

Check workflow and job identity, triggers, branch and schedule filters,
runner, concurrency, timeouts, permissions, conditions, ordered steps, exact
commands, immutable action pins and inputs. Reject unexpected execution
fields. Independently check checkout credentials and setup consistency.
Protect report output wiring, the trusted publisher predicate and token
placement. No PR job may receive issue-write permission.

[ADR 0011](0011-publication-currency.md) separates the PR audit from
trusted publication. Check both step predicates and the trusted step's
report outputs. The read-only ref token belongs only to the latter step;
the issue token remains confined to the separate publisher.

Keep actionlint. Parsing does not interpret shell commands or prove GitHub
will execute a job. Test negative changes in memory alongside harmless
formatting changes. Review actual hosted permissions and results separately.
The parser is for offline tests only, never a live or publisher dependency.

## Publisher context

[Actions string comparisons](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions)
are case-insensitive. Treat job predicates as filters, not proof of
the exact repository, branch or event. The live job checks those
values before its trusted operation. The publisher needs a separate
check because it must still report a genuine live-job failure.

`publisher-context` has no dependencies, checkout, actions, token
inputs or permission grants. Its single shell step checks the exact
repository and main ref for push, schedule or manual dispatch. Require
its successful [job result](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#needs-context)
before starting `publish-issue`. Accept only success or failure from
`live`; block skipped or cancelled audits and cancelled runs.

This checks the run identity, not receipt integrity, revision currency
or the safety of arbitrary changes to the workflow itself. Preserve
the separate publisher checks and protected workflow review. A
publisher-only rerun cannot use reports from a previous attempt.
