# ADR 0014: Verification strategy and independent controls

Date: 2026-12-13

Status: Accepted. Extends [ADR 0005](0005-strict-verification.md).

## Decision

Use the strict [source inventory](../../tools/inventory.py) for architecture
checks, coverage sources and test discovery. Do not let traversal errors,
symlinks or non-regular Python inputs silently narrow the test surface.
Keep Git membership checks for tests. A shared inventory is not an
independent oracle: test it directly with synthetic trees and failures.
Do not prune real `__pycache__` subtrees: ignore ordinary bytecode but
reject Python sources or symlinks inside caches. Otherwise a source that
the original architecture scan inspected could disappear silently.
Match the original `*.py` convention in both the walker and Git index:
test the filename ending, not `Path.suffix`, which misses `.py` and
other dot-only stems.

Tests at a trust boundary must state expected results independently, not
derive them from the code being tested. Pair negative examples with a valid
control. Test the final action, including the mock issue write, not merely
the parser's return value. For critical guards, use isolated, reversible
in-memory faults and require the intended failure, not an unrelated error.
The [report matrix](../evidence-contract.md) and [workflow contracts](0010-workflow-contracts.md)
cover distinct boundaries. Neither replaces a hosted check.

The [guard controls](../../tests/properties/test_guard_sensitivity.py)
pair plausible but contradictory snapshots with the expected mock issue
payload. They isolate route scope, correlated clock shifts, attempt
binding, rechecks and explicit final confirmation. A bypass is injected
only within the test. If a new guard makes an old bypass ineffective,
review both protections and replace the counterexample with one that
still demonstrates the intended boundary. Never weaken production logic
to make a mutation observable.

Check [raw observation guards](../../tests/properties/test_raw_evidence_guards.py)
before terminal-origin filtering. The declared count covers all returned
rows, including non-matching paths. A malformed non-matching row is not
permission to shrink the snapshot.

## Alternatives and limits

- Standard discovery: on this candidate both loaders found the same test
  identities. Ordinary discovery with the checkout as top level also added
  that directory to the import path. Keep isolated discovery and standard
  library test execution. A staged deletion can still change the baseline.
- [Hypothesis strategies](https://hypothesis.readthedocs.io/en/latest/reference/strategies.html)
  (deferral superseded by [ADR 0020](0020-independent-verification.md))
  could explore longer, stateful inputs and shrink failures. For the
  current finite decision tables use deterministic combinations and
  explicit edge cases. Reconsider if sequence length or generated
  structures make the examples hard to minimise manually.
- [Coverage.py branches](https://coverage.readthedocs.io/en/latest/branch.html)
  measure source transitions, not the CPython branch arms reported here.
  [Subprocess measurement](https://coverage.readthedocs.io/en/latest/subprocess.html)
  would require checking startup and data collection under the isolated
  launcher. Keep the current statement floors and informational branch
  counts. No subprocess credit, no implied path completeness.
- [h11](https://h11.readthedocs.io/en/latest/) offers HTTP/1.1 protocol
  parsing. It would not own our DNS, address pinning, redirect validation,
  TLS, deadlines or credential separation. A replacement needs differential
  framing and resource-limit fixtures before changing the runtime.
- Keep the authenticated GitHub client separate from discovered feed I/O.
  The revision channel is a narrow interface for trusted code, not a
  sandbox. Do not infer integrity of arbitrary child code from framing,
  import restrictions or a report binding.

These are design comparisons, not performance measurements of third-party
alternatives. No new packages or production permissions are required.
