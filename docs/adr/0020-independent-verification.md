# ADR 0020: Independent executable evidence specification

Date: 2026-12-13

Status: Accepted. Supersedes only the deferral of generated testing
in [ADR 0014](0014-verification-strategy.md). Keep the existing runner,
strict diagnostics, offline guard, statement gates and finite controls.

## Context

A producer and a receiver can agree on the wrong answer. For example,
both may accept two selected URLs and one managed URL when no delegation
exists. Encoding a production report and decoding it again cannot test
the underlying assumption. A useful counterexample must also survive
changes to the wording or order of diagnostics.

## Decision

Keep expected results in a standard-library-only reference package:

- [Obligations](../../tests/reference/obligations.py): derive required
  scope and classifications from independently supplied inputs.
- [Execution](../../tests/reference/execution.py): model required,
  attempted and evaluated identities, missing work and valid skips.
- [Recovery](../../tests/reference/recovery.py): decide whether a pair
  of outcomes can support the requested issue action.

Use small exhaustive tables for decisions. Use [Hypothesis](https://hypothesis.readthedocs.io/en/latest/stateful.html)
to explore larger structures and event sequences. Tests, not the
reference package, translate between the two representations.
Start from the original synthetic input, not a scope returned by
the implementation. Keep all cell observations for comparison but
commit no URL from a partially observed prefix. Count the raw
references before grouping by URL.
The model must not call the planner, validator or outcome logic it
is judging. Where the wire format lacks a distinction, explicitly
test the model and producer separately; do not infer receiver proof.

For every critical decision keep an accepted control and a rejected
counterexample. Remove a guard only in memory and check that the
specific rejection fails for the intended reason. Do not count an
unrelated exception as a successful mutation test.

## Consequences

The two development pins in [the tooling manifest](../../requirements-dev.txt)
are absent from production and the privileged publisher. Require hashes,
compatible wheels, deterministic examples and no persistent example
database. Keep local caches inside the ignored tooling directory.
Use `./geofeed test properties` for a focused replay and
`./geofeed check` for the complete gate. Minimise new failures and
keep a named regression, not just a generator seed.

Only the four existing suites contain executable tests. Reference and
support packages are helpers. Compare discovered IDs against the
[migration manifest](../test-identity-migration.tsv) and the previous
revision when reorganising. A matching count can conceal replacements.

Enumeration proves only the stated finite domain. Sampling does not
establish completeness. An independent model can itself be wrong:
review the requirement and both implementations before changing an
expected answer. Revert test infrastructure and development pins
together; do not weaken a gate to accommodate a missing dependency.
