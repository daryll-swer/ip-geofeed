# ADR 0005: Strict execution and offline verification

Date: 2026-12-13

Status: Accepted. Extends [ADR 0004](0004-source-package.md).
[ADR 0010](0010-workflow-contracts.md) supersedes whole-workflow text matching only.

## Decision

Require optimisation level zero in addition to the launcher flags.
Direct invocation with `-O` or `-OO` can otherwise remove assertions
even with warnings treated as errors.

Read a single exact final CPython release from [the pin](../../.python-version). Enforce `-I -B -bb -X dev -X warn_default_encoding -W error` at runtime, not just in CI. Disable site initialisation with `-S` for the publisher and maintenance commands and, under [ADR 0016](0016-publication-integrity.md), the CI parent. The launcher supplies the flags; runtime checks reject drift. An unraisable exception is not necessarily a normal warning: the test runner also monitors unhandled exceptions.

Use hash-verified wheels and actionlint in a new ignored `.tooling/` directory. Keep strict mypy including tests, Ruff lint and formatting, complexity checks and actionlint. Use narrow, explained exceptions for necessary subprocess calls. No editable installation or global tool writes. Weekly stable release discovery is a maintenance signal, never an automatic upgrade or geofeed failure.

## Evidence and limits

Run unit, deterministic property, subprocess integration and contract suites. Guard against accidental network calls in the test process. This is not an OS sandbox for subprocesses. Use fake transports and clocks. Contracts check the package graph, selected documentation and workflow invariants; actionlint checks workflow syntax. Review actual job permissions and behaviour separately.

Use CPython monitoring for executable statement lines under `src/` in the test process. Include unimported source files and enforce the reviewed critical-module floors in [the coverage collector](../../tools/statement_coverage.py) on full runs. Subprocess lines are not credited. Statement coverage does not prove both sides of a decision were exercised. Retain failure-path tests when refactoring. A finite credential-pattern scan cannot prove there are no secrets.

Requiring a pinned interpreter and fresh bootstrap trades convenience for repeatability. Interpreter upgrades need runner, wheel, lint-target and monitoring checks. Local setup and CI need network access to acquire dependencies. Offline validation itself must not depend on registry or publisher availability.

## Tooling reassessment

On the pinned interpreter at `a453454`, [standard unittest discovery](https://docs.python.org/3.15/library/unittest.html#unittest.TestLoader.discover) and the isolated runner found the same 232 test IDs. With the checkout as the top-level directory, standard discovery also added that directory to `sys.path`. Restoring the path afterwards would not isolate imports during discovery. Keep an explicit checkout inventory and use the standard library to load and run each module's tests.

Both `test` and `check` require a Git checkout. Missing index-listed Python test files, invalid packages, duplicate case IDs, empty modules, a case-count shortfall or an entirely skipped suite run fail verification. Individual skips remain visible. An escaping `SystemExit` during offline testing is a failure even if its code is zero; `check` still attempts the quality and secret-scan gates. This is not a sandbox. Review the diff and compare test IDs against the baseline: a staged deletion or a removed method can change the inventory itself.

Keep deterministic generated cases for the finite routing matrix, address partitions and fragmented responses. A property framework could help minimise failures in larger input spaces, but these tests already have bounded, replayable examples. Do not introduce another runner, a mutation framework or a global toolchain merely to change how these checks are invoked. Compare a proposed replacement on the same checkout, including test IDs, rejected fixtures, import isolation, diagnostics and measured coverage. No third-party tool comparison is implied by a local standard-library experiment.

## Verification failure modes

The [engineering review](../reviews/2026-12-13-hardening.md) found checks that
accepted narrower evidence than intended. Retain the existing runner and
tools. Require a failing example and a valid control for each critical
guarantee. Test untrusted handoffs independently of the producer. Assess the
valid, invalid, unavailable, contradictory and boundary cases before editing.

- A passing test in one suite cannot stand in for an entirely skipped suite.
  Require at least one executed method in each selected suite. Individual
  skips remain visible; a skipped subtest is not a skipped method.
- A syntax error in an unimported source can surface during coverage inventory.
  The coverage diagnostic reports a bounded, escaped relative path and a line
  number when available, without source text. Still attempt the quality and
  secret-scan gates independently. Do not turn a user interrupt into a
  verification result. This is not whole-log redaction: test tracebacks and
  independent tools such as Ruff can include source excerpts.
- Exercise fixture exits and cleanup, not just failures inside test methods.
  Test the real audit hook in a disposable process with synthetic events.
  Exercise site-free commands through the launcher without credentials or
  requests to publish or fetch.
- Workflow syntax alone cannot establish command order or whether required
  steps run. Check the [workflow contracts](../../tests/contracts/test_workflows.py)
  against the reviewed jobs and reject unsupported structures. The original
  full-text checks caught skipped steps but coupled tests to YAML formatting.
  Preserve exact command contents, including multiline commands, under ADR 0010.
  Never regenerate expectations automatically. Keep pins and checkout credentials independently
  checked. Use in-memory negative cases, never an experimental privileged workflow.

Keep new infrastructure only when it protects a measured gap. Independent
review before deployment should include trust boundaries, failure behaviour,
maintenance cost and whether a reader can resume from the repository alone.

## Reading the measurements

The statement-line thresholds remain the only coverage gates. The second percentage reports CPython bytecode branch arms, not source-line transitions, paths or condition combinations. It is informational and is not interchangeable with [coverage.py branch coverage](https://coverage.readthedocs.io/en/latest/branch.html). A partial suite still uses all source files as the denominator.

Compile the checked-out source for the inventory, including nested code and unimported modules. Count each branch site once per [LEFT or RIGHT monitoring event](https://docs.python.org/3.15/library/sys.monitoring.html), even in loops. Optimised jumps can bypass cleanup instructions, so an observed destination can differ from the nominal one. Report those differences without discarding a known arm. Exclude and report unmatched arms separately. On a runtime upgrade, investigate any exclusions, recheck the [control-flow fixtures](../../tests/unit/test_coverage.py) and compare like-for-like measurements before changing a floor.
