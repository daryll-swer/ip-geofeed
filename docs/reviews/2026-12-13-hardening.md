# Engineering review: geofeed hardening

Historical comparison of `9d8223b` with `d423998`. The findings below describe
the 280-test candidate, not the current checkout. See [task state](../../PLANS.md)
for follow-up results and [ADR 0005](../adr/0005-strict-verification.md#verification-failure-modes)
for verification requirements.

## Findings in priority order

1. **Workflow tests miss unnamed commands.** In memory, appending a harmless
   unnamed `run` step separately to the validation and publisher jobs left all
   seven [workflow contracts](../../tests/contracts/test_workflows.py) green.
   The command lists match eight-space mappings but not six-space list items.
   No extra command was found in the actual jobs. Check every step or reject
   unsupported forms. Prove extra commands, skipped required steps and tolerated
   failures are detected. Keep actionlint for syntax and review permissions
   independently.
2. **An invalid source can interrupt later checks.** A synthetic syntax error
   from the [coverage inventory](../../tools/statement_coverage.py) escaped the
   [verification wrapper](../../tools/verification.py); neither quality nor
   secret-scan callback ran. This fails the process, not a false pass. Classify
   syntax failures with a bounded path/line diagnostic, return 1 and test that
   both later gates run once. Preserve keyboard interrupts.
3. **Skips are assessed across the whole selection.** A skipped method alone
   failed the runner; paired with a passing method it succeeded. An entire
   selected suite could consequently skip without failing a combined run.
   Consider requiring one executed method per selected suite. Test mixed
   selections, legitimate method skips and subtest skips separately.
4. **Coverage gaps, not observed production failures.** Retain teardown and
   cleanup exit probes as regressions alongside setup tests. Two one-off
   checks passed: the offline hook recorded a caught synthetic audit event
   and restored exception handlers, and both site-free commands returned help
   through the launcher with local and simulated CI selection, without
   credentials. Add permanent tests. The in-process guard does not sandbox
   subprocesses.

## Typing

Historical results. [ADR 0013](../adr/0013-error-boundaries.md#structured-diagnostics-and-typing)
adopts the first option set below. The expression probe remains advisory.

The [pinned mypy](../../requirements-dev.txt) diagnostics below supplement
the required strict checks; they do not change CI policy. Run each option
set independently with `.tooling/bin/mypy --strict --no-incremental
--cache-dir=.tooling/mypy-review` and targets `src tools tests`.

| Additional options | Baseline | Candidate |
| --- | ---: | ---: |
| `--disallow-any-explicit --disallow-any-unimported --disallow-any-decorated` | 3 | 0 |
| `--disallow-any-expr` in production | 86 | 40 |
| Same, tooling | 17 | 17 |
| Same, tests | 583 | 624 |

The [decoder](../../src/ip_geofeed/networking/transport.py) now returns
values typed as `object`. Callers must narrow them. Report literals restrict
internal states; runtime checks still validate incoming fields before casts.
The first option set detected deliberate examples of an explicit `Any`,
an unfollowed import leaking into an argument type and a decorator erasing
the result type. Recommend enabling these three flags together in a separate
policy decision after confirming the pinned CI environment. The expression
check counts diagnostics, not defects: one untyped value can affect many
expressions. The expanded tests include dynamic mock payloads. Prefer typed
fixture builders and explicit assertions at JSON boundaries to blanket casts.
Recheck each directory independently before proposing a stricter gate.

## Structure and tools

Keep the source package, lazy CLI dispatch and separate unprivileged and
privileged paths. The [import contracts](../../tests/contracts/test_architecture.py)
check dependency direction and cycles, not runtime isolation. The bespoke
checks have a maintenance cost but protect specific failure cases.

| Option | Assessment |
| --- | --- |
| [unittest](https://docs.python.org/3.15/library/unittest.html) | Retain its runner. Plain discovery alone lacks the checkout inventory, module-origin and replacement-hook checks. Compare test IDs and import paths before simplifying. |
| [pytest](https://docs.pytest.org/en/stable/how-to/unittest.html) | Can run existing cases, but direct fixture injection and parametrisation are limited for TestCase methods. Migration would still need equivalent isolation and discovery checks. |
| [Hypothesis](https://hypothesis.readthedocs.io/en/latest/reference/api.html) | Shrinking could help explore complex report combinations. Keep deterministic finite matrices for now; require bounded runs and reproducible counterexamples before adoption. |
| [Coverage.py](https://coverage.readthedocs.io/en/latest/branch.html) | Its source-line transitions differ from the current CPython branch arms. Compare on the same fixtures, including child processes, before changing thresholds. |
| [Mutation testing](https://mutmut.readthedocs.io/en/latest/) | Restoring the five original behaviours in memory already demonstrated sensitivity to these defects. A wider automated campaign would need isolated sources, a compatible runner and a time budget. |

Third-party alternatives were assessed from documentation, not installed or
benchmarked. Compatibility with the exact pinned interpreter, wheel availability
on both supported platforms, transitive hashes and isolated cache paths remain
unverified for any proposed replacement. See [ADR 0005](../adr/0005-strict-verification.md).
