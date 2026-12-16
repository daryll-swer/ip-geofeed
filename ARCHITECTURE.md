# Execution and troubleshooting

[The publication](geofeed.csv) is a Git blob on `main`. All Python code
is for validation, monitoring and maintenance. Nothing here serves the
CSV, edits APNIC or originates routes. For an ordinary location change
follow the [operator walkthrough](README.md#updating-the-geofeed).

## Follow a command

The [launcher](geofeed) starts isolated CPython with development checks,
strict bytes handling, default-encoding diagnostics and warnings as errors.
[Runtime checks](src/ip_geofeed/runtime.py) enforce the final release in
[.python-version](.python-version). [Dispatch](src/ip_geofeed/cli.py) loads
only the selected command's dependencies. The CI adapter and issue writer
run without site packages. The CSV reader needs pinned ISO data.

| Entry point | Owner and data flow |
| --- | --- |
| `bootstrap`, `test`, `check` | [Bootstrap](tools/bootstrap.py) installs pinned tools locally. [Verification](tools/verification.py) runs standard unittest discovery with offline guards, strict quality checks and a limited secret scan. |
| `validate`, `compare` | [Feed](src/ip_geofeed/feed/) validates bounded inputs. Only plain local `validate` can repair the working CSV. Comparison with a historical file or Git blob is read-only. |
| `audit`, `verify-publication` | [Live entry](src/ip_geofeed/live.py) checks accepted inputs before creating transport. [Audit](src/ip_geofeed/audit.py) and [publication](src/ip_geofeed/publication.py) own the loops that count actual work. |
| `ci-live` | [Workflow adapter](tools/live_checks.py) constrains a child process, verifies its output and binds the GitHub run and attempt. |
| `reconcile-issue` | [Issue writer](src/ip_geofeed/github/issues.py) checks current evidence and reconciles the one bot-owned issue. Never run it as a local experiment. |
| `check-runtime` | [Maintenance](src/ip_geofeed/operations/maintenance.py) checks stable Python releases separately. It cannot select a new pin. |

Operational checks call [authority](src/ip_geofeed/authority/) and
[routing](src/ip_geofeed/routing.py), which use the bounded
[network client](src/ip_geofeed/networking/). The client does not decide
report severity. [Domain primitives](src/ip_geofeed/domain/) have no
workflow dependency. [Results](src/ip_geofeed/results.py) perform no I/O.
The [GitHub layer](src/ip_geofeed/github/) consumes results, not registry
objects or downloaded bodies. See [the workflows](.github/workflows/).

The [parser](src/ip_geofeed/feed/parser.py) returns checked rows and
line-numbered warnings. Every `validate` path applies the same publication
checks after parsing and admission: reject the first row warning and
require a final CRLF. This is a publication rule,
not a change to CSV interoperability. Comparison stays advisory about
warnings and the historical base. Live jobs retain their own warning
and recovery semantics.

## Local file repairs

The [offline CLI](src/ip_geofeed/feed/comparison.py) owns the only
repair path: bare `validate` at the checkout root with neither `CI` nor
`GITHUB_ACTIONS` set. Explicit paths and policy overrides are read-only. A leading
UTF-8 BOM, LF separators and a missing final CRLF are byte-level changes.
Do not serialise parsed rows back to CSV: that would lose comments,
spacing and original field text. Check policy, syntax and admission
before replacing the file. Never edit Git's index.

The [file helpers](src/ip_geofeed/feed/files.py) stage bytes beside the
original and recheck file identity, content and metadata before an atomic
rename. Preserve ordinary permissions. Refuse links, a read-only source
that needs repair or an observed conflicting edit. This assumes a trusted
local checkout with a single writer; it does not lock out an editor saving
between the last check and the rename.

[Required validation](.github/workflows/validate.yml) uses
`validate --check` so that CI inspects the submitted bytes. A file path,
policy override, different working directory or either CI variable (even
empty) also selects read-only behaviour. Only the bare local repair path
adds a missing terminator before validation. History and downloaded files
are never repair targets. Test through the launcher in a disposable checkout,
including failure and no-op cases.

## What counts as checked?

1. **Candidate.** Read the working CSV and [managed policy](geofeed-policy.json).
   Reject duplicate canonical prefixes and malformed geography. The
   historical base is advisory; live checks instead require the working
   CSV and policy to match both blobs of the event commit. A proven
   difference remains a failure even if the other file is unreadable.
2. **Routing (audit).** Validate a complete RIPEstat `bgp-state` snapshot
   including row count, timestamp and AS paths. Select terminal AS149794
   origins, not a terminal AS set. [Routing](src/ip_geofeed/routing.py)
   counts rows, collectors and matching paths separately, then returns
   distinct prefixes ordered by family, numeric address and prefix length.
   `Observation` checks the count and strict ordering. The audit consumes
   that tuple directly for RPKI at each observed length. Invalid and
   NotFound are conclusive; unavailable is not. Zero matches warns.
   No usable snapshot means
   unknown scope, not zero. Continue independent registration work.
3. **Authority (both jobs).** For each candidate, corroborate APNIC
   registration ranges, split at overlapping boundaries and check all
   relevant cells. A leased range needs evidence for the whole row. Only
   a completed row contributes its selected URLs. An interrupted row
   cannot donate a partial selection. Count distinct URLs across rows.
4. **Feeds.** Audit validates the syntax of each selected managed feed,
   not the presence of proposed rows in yesterday's download. Publication
   separately compares each complete body to the accepted bytes. On
   mismatch, allow convergence, refresh APNIC selection and use a fresh
   sweep. A lost final revision confirmation cannot yield a clean result.
5. **Handoff.** A conclusive negative counts as evaluated. A timeout does
   not. A finding is not a unit of work. The [recovery decision](docs/adr/0024-issue-recovery.md)
   defines which results can close the issue.

Registration discovery is APNIC-specific. Registration parsing and HTTP
requests use the same [HTTPS URL rules](src/ip_geofeed/networking/addresses.py);
registration does not take port exceptions from a transport. The policy
requires empty `delegations` and `https_ports` arrays. That does not
exclude an authorised third-party lease.
[Network safety](docs/adr/0023-network-safety.md) explains the distinction.

## Limits and failure semantics

| Bound | Owner and meaning |
| --- | --- |
| 1,024 candidate prefixes; 4,096 distinct selected URLs | [Common bounds](src/ip_geofeed/domain/common.py). Admission, discovery and result checking share these limits. Historical and fetched CSV parsing is not candidate admission. |
| 30,000 RIS rows | [Observations](src/ip_geofeed/domain/observations.py). Bounds the raw snapshot and hence distinct RPKI work. Reject snapshots over 12 hours old or over five minutes ahead at evaluation. |
| 20 MiB feed; 500,000 data rows | [CSV reader](src/ip_geofeed/feed/records.py). Own and selected managed feeds require CRLF. Historical/external parsing accepts LF with a warning. |
| 15 minutes audit; two hours publication | Operation budgets, not job timeouts. The adapter allows 16 and 121 minutes respectively; Actions allows 20 and 130 minutes for the jobs. |
| 100 findings; 32,768 ASCII characters | Per live result. Informational compaction cannot establish missing work. See [diagnostic retention](docs/adr/0024-issue-recovery.md#diagnostic-retention). |

For **live commands** exit 0 can mean pass **or warning**; 1 is failure,
2 incomplete, 3 superseded. The adapter treats confirmed supersession as
a successful no-op while retaining that outcome. The writer must not
mutate on an obsolete run. Offline validation has a different contract:
invalid candidates exit 1; an unavailable comparison base alone warns.

## Diagnose in order

1. Reproduce offline with the [documented commands](AGENTS.md#make-and-verify-a-change).
   Verify the event SHA, actual diff, policy and comparison base.
2. In **Live geofeed checks**, open the accepted revision step of `audit`
   and `publication` for the same run and attempt. Check the revision,
   `"outcome":"pass"` and `"complete":true` in each JSON result, then
   compare evaluated and expected counts. A warning can exit zero. For
   missing output or a mismatched exit, check checkout, runtime and the
   adapter before drawing network conclusions.
3. Separate local bounds from unavailable APNIC data. Check covering
   objects, more specific registrations, lease evidence and references.
   Separately check snapshot freshness, observed origins and ROAs.
4. For a mismatch, check the accepted bytes, redirect chain, cache
   timing, rediscovery and final main revision. Never combine sweeps.
5. Read the action in `publish-issue` and confirm the state of issue #14.
   If notification failed, inspect the latest main run and issue identity
   separately. For recovery use a newly authorised [full trusted run](README.md#troubleshooting),
   not a writer-only rerun or historical output.

Only for authorised **external diagnosis**, from a trusted clean checkout
of the current accepted main revision:

```sh
./geofeed audit --revision "$(git rev-parse HEAD)"
./geofeed verify-publication --revision "$(git rev-parse HEAD)"
```

These make external requests and emit JSON; they do not update issues.
They are not part of offline PR acceptance.

## Regression map

Under [tests](tests/), start with the relevant behaviour, then run the
full checks. Use fixtures for providers and a controlled clock for timing.

| Change | Start with |
| --- | --- |
| Candidate, ISO, historical comparison and protected rows | `acceptance/test_cli.py`, `acceptance/test_operator.py`, `unit/test_feed.py`, `properties/test_feed_properties.py` |
| APNIC ranges, leases, origins and RPKI | `unit/test_registry.py`, `unit/test_audit.py`, `unit/test_routing.py`, `properties/test_networks.py`, `properties/test_routing.py` |
| DNS, TLS, redirects, response bounds and retries | `unit/test_transport.py`, `unit/test_http_retry.py`, `properties/test_http.py` |
| Convergence, result bounds and handoff | `unit/test_publication.py`, `unit/test_live_commands.py`, `acceptance/test_handoff.py` |
| Permissions, currency, ambiguous writes and recovery | `acceptance/test_workflows.py`, `unit/test_github_client.py`, `unit/test_issue_publisher.py`, `unit/test_issue_reconciliation.py` |
| Toolchain and isolation | `unit/test_bootstrap.py`, `unit/test_runtime.py`, `unit/test_offline.py` |

[Historical decisions](https://github.com/daryll-swer/ip-geofeed/tree/a97c5e07357cf9d9e7de290cf673ff365d2d1e25/docs)
explain retired mechanisms, not present-day acceptance criteria.
