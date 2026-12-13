# Geofeed architecture

The operational unit is a Git checkout. [README](README.md) covers setup; [AGENTS](AGENTS.md) covers diagnosis and boundaries. [PLANS](PLANS.md) records rollout evidence.

## Entry points and dependencies

The POSIX [launcher](geofeed) selects the interpreter and executes [src](src/__main__.py) in isolated mode. [Runtime](src/ip_geofeed/runtime.py) verifies the pin and flags. [Dispatch](src/ip_geofeed/cli.py) loads just the command selected. Development commands explicitly load checkout tooling without exposing the repository root as a general import directory.

| Command | Owner inside `src/ip_geofeed/` unless stated | Effect |
| --- | --- | --- |
| `validate`, `compare` | `geofeed/comparison.py`, `files.py`, `parser.py`, `geography.py` | Read candidate, policy and optional comparison; never rewrite data |
| `audit` | `operations/publication.py` and `operations/audit.py` | Check authority, selected publications and observed route origins |
| `verify-publication` | `operations/publication.py`, `publication/verification.py`, `publication/cache.py` | Check accepted main bytes and poll managed publications |
| `reconcile-issue` | `github/issues.py`, `reporting.py`, `currency.py`, `client.py` | Check reports, run identity and issue state before an authorised mutation |
| `check-runtime` | `operations/maintenance.py` | Read release evidence; never change the pin |
| `bootstrap`, `test`, `check` | Repository `tools/` | Provision pinned tools or exercise offline gates |

`domain/` defines network ranges, policy, input errors and public reports. Keep it independent of I/O adapters. `authority/` interprets APNIC registration, RPSL, reference precedence, containment and RIPEstat evidence. `networking/` owns deadlines, address checks, dialling, WHOIS, HTTP framing and transport. Workflow permissions are enforced by GitHub, not by import boundaries.

## Data and trust boundaries

1. The required `validate` job checks candidate and policy independently of historical availability. Compare semantic rows only when both inputs are usable. Do not confuse this with the accepted-byte check. See [ADR 0007](docs/adr/0007-independent-comparison.md).
2. Unprivileged live checks discover URLs from APNIC, not documentation. Check public DNS answers and pin the address for each connection, including redirect targets. Bound DNS to 12 seconds, headers to 64 KiB and bodies to 20 MiB. Allow five redirects and up to three transient attempts of 120 seconds within the outer budget. Ordinary audit: 15 minutes. Managed publication: two hours. Preserve incomplete and superseded outcomes. See [ADR 0002](docs/adr/0002-independent-validation-and-publication.md).
3. Treat JSON reports as untrusted input. The trusted main publisher alone receives issue-write capability. It uses a fixed GitHub origin, 120 seconds overall, 30 seconds per exchange and at most three eligible read attempts. Recheck freshness before mutations, send once, reconcile uncertain outcomes by reading. There is no atomic transaction with GitHub branch state. See [ADR 0003](docs/adr/0003-issue-reconciliation.md).
4. Release drift is a separate maintenance finding. Never classify it as a network incident.

## Maintenance decisions

[Source package](docs/adr/0004-source-package.md) · [Strict verification](docs/adr/0005-strict-verification.md) · [HTTP boundary](docs/adr/0006-http-boundary.md). The [original CI decision](docs/adr/0001-geofeed-ci.md) is historical. Change entry points, workflow callers, documentation and contract tests together.
