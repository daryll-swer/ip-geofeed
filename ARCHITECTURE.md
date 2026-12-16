# Execution and troubleshooting

Publication is static. The validator is a monitor, not a publication server.
The shell launcher enforces isolated CPython, bytes warnings, development
diagnostics, default-encoding warnings and warnings as errors. The pin
comes from [.python-version](.python-version). Commands load only the
dependencies they need. The writer and CI adapter run without site packages.

## Entry points

| Path under src/ip_geofeed | Responsibility |
| --- | --- |
| cli.py, runtime.py | Dispatch and interpreter checks |
| feed/ | Local files, Git blobs, policy, CSV, ISO and comparison |
| live.py | Accepted input admission before external requests |
| authority/ | APNIC registration cells, identity and lease evidence |
| routing.py | RIS observation and RPKI envelope and payload validation |
| networking/ | Validated connections, HTTP, WHOIS and deadlines |
| audit.py, publication.py | Distinct work and direct final outcomes |
| results.py | Bounded public representation, no network calls |
| github/ | Revision channel, authenticated API, rendering and #14 |
| operations/maintenance.py | Advisory Python release check |

[Validation](.github/workflows/validate.yml) runs bootstrap, validate,
compare and check. [Live monitoring](.github/workflows/live-audit.yml)
runs on trusted main only. [Maintenance](.github/workflows/python-maintenance.yml)
is independent. These are the only workflows.

## Investigate in order

1. Validate the candidate and [policy](geofeed-policy.json). Only the
   managed-only policy is accepted. More than 1,024 candidate prefixes,
   non-empty delegations or custom port exceptions are not supported.
   Do not confuse this with actual third-party lease authorisation.
2. On a trusted checkout, check CSV and policy against the event commit.
   A different readable sibling remains evidence of drift even if another
   file cannot be read. An unavailable comparison base is advisory only.
3. Check APNIC ranges, registration identity, applicable most-specific
   references and lease evidence. One URL can serve several rows.
4. Distinguish unavailable RIS, no matching routes and failed origins.
   Validate each distinct observed prefix at its actual length. An
   independent APNIC check can still succeed when RIS is unavailable.
5. Check published bytes, cache timing, refreshed selection and final
   revision confirmation. Do not mix responses from different sweeps.
6. Inspect the writer separately. If #14 is missing or its bot marker
   changed, stop for operator intervention. If a write raced with a new
   run or the outcome is unknown, inspect the issue and latest main run.
   Use a new full trusted run when authorised, not a writer-only rerun.

For authorised external diagnosis only, from the repository root:

```sh
./geofeed audit --revision "$(git rev-parse HEAD)"
./geofeed verify-publication --revision "$(git rev-parse HEAD)"
```

The outputs are bounded JSON. Exit 0 means pass or warning, 1 failure,
2 incomplete, 3 superseded. In CI an obsolete publication is a no-op;
it cannot close the issue. A job failure without output is not a clean run.

See [network safety](docs/adr/0023-network-safety.md) and
[automatic recovery](docs/adr/0024-issue-recovery.md).
Older [decisions and evidence contracts](https://github.com/daryll-swer/ip-geofeed/tree/a97c5e07357cf9d9e7de290cf673ff365d2d1e25/docs)
describe the retired implementation, not current acceptance requirements.
