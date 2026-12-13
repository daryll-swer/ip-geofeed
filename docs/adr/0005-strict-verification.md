# ADR 0005: Strict execution and offline verification

Date: 2026-12-13

Status: Accepted. Extends [ADR 0004](0004-source-package.md).

## Decision

Read a single exact final CPython release from [the pin](../../.python-version). Enforce `-I -B -bb -X dev -X warn_default_encoding -W error` at runtime, not just in CI. Disable site initialisation with `-S` for the publisher and maintenance commands. The launcher supplies the flags; runtime checks reject drift. An unraisable exception is not necessarily a normal warning: the test runner also monitors unhandled exceptions.

Use hash-verified wheels and actionlint in a new ignored `.tooling/` directory. Keep strict mypy including tests, Ruff lint and formatting, complexity checks and actionlint. Use narrow, explained exceptions for necessary subprocess calls. No editable installation or global tool writes. Weekly stable release discovery is a maintenance signal, never an automatic upgrade or geofeed failure.

## Evidence and limits

Run unit, deterministic property, subprocess integration and contract suites. Guard against accidental network calls in the test process. This is not an OS sandbox for subprocesses. Use fake transports and clocks. Contracts check the package graph, selected documentation and workflow invariants; actionlint checks workflow syntax. Review actual job permissions and behaviour separately.

Use CPython monitoring for in-process executable statement-line coverage. Include unimported source files and enforce the reviewed critical-module floors in [verification](../../tools/verification.py) on full runs. Subprocess lines are not credited. This is not branch coverage or a correctness proof. Retain failure-path tests when refactoring. Treat missing tests, unhandled exceptions and failed gates as failures. A finite credential-pattern scan cannot prove there are no secrets.

Requiring a pinned interpreter and fresh bootstrap trades convenience for repeatability. Interpreter upgrades need runner, wheel, lint-target and monitoring checks. Local setup and CI need network access to acquire dependencies. Offline validation itself must not depend on registry or publisher availability.
