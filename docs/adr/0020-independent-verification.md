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
- [Diagnostics](../../tests/reference/diagnostics.py): specify the
  applicable stages, severities, subjects and minimum work.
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

### Clarification: vocabulary and behaviour

A new diagnostic can pass generic extension checks without ever
appearing in an existing test. Keep a closed, reviewed inventory
of what this implementation recognises, including transformations.
This is a test obligation, not a wire-format restriction on
unrecognised v4 extensions. See the [cross-layer checks](../evidence-contract.md#cross-layer-checks).

Test vocabulary coverage and behaviour separately. An inventory
comparison can reveal an omitted family but cannot establish that
its cases have the right outcome. Conversely, a table of correct
examples does not detect a newly introduced family by itself.
Neither substitutes for comparing both receivers and the resulting
issue action with a control that can legitimately recover.

Run `./geofeed test contracts` for the [emission inventory](../../tests/contracts/test_diagnostic_inventory.py).
It checks known call forms and their reviewed transformations, not
arbitrary Python data flow. Compare complete dynamic calls and their
multiplicity per module. A trailing argument can change the subject
or turn a fetch interruption into a byte-mismatch claim. A harmless
rename can also require review. Removing a transformed family from the
model must fail even if the receiver tests still pass for every
remaining code. For a new wrapper or indirect call, trace the
source and add a behavioural test at its caller.

Check receiver reservations separately. A receiver can narrow the
meaning of an extension without any corresponding producer edit.
Compare the reserved tables with independently specified cases and
keep a valid unknown extension as a control. For errors excluded
from live reports, check the enclosing function and number of
occurrences. This does not prove which callers can reach a branch.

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
