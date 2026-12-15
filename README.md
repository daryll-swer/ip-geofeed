# AS149794 IP Geofeed

Public IPv4 and IPv6 geolocation data for geofeed consumers and network operators.

**Publication:** [geofeed.csv](https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv)

**Operator URL:** [www.daryllswer.com/geofeed](https://www.daryllswer.com/geofeed)

The publication follows the repository's `main` branch. APNIC registration supplies the authoritative discovery reference; the validator does not hardcode either publication URL.

## Checks

| Check | Purpose | Merge requirement |
| --- | --- | --- |
| Local validation | Parse proposed data, validate policy and run offline tests, lint, formatting and type checks | Required `validate` check |
| Live audit | Check APNIC authority, selected feeds and observed AS149794 route authorisation | Non-blocking |
| Publication verification | Compare managed published feeds with accepted file bytes | Post-publication, non-blocking |

The live audit checks registry authority even for new prefixes that are not yet published or visible in BGP. Owned address space may be dormant or leased to another ASN. Third-party address space needs routing-authorisation evidence within the actual leased range.
Where a prefix spans multiple registrations, each part is checked
separately. One prefix can therefore have both a missing-reference
warning on owned space and an authorisation failure on another range.

Blank location fields are intentional for some prefixes. Postal codes and nested, more-specific location entries are preserved. Actual geographic accuracy remains the operator's responsibility.

The required check validates the proposed feed even when the previous version cannot be parsed. Use `./geofeed compare --base PATH` to review changes against a previous file. If historical comparison is unavailable, review the file diff directly. See [the comparison decision](docs/adr/0007-independent-comparison.md).

## Local Validation

Use regular files for the candidate, policy and optional comparison. Do not supply a pipe or a symlink. An unavailable historical file affects comparison only.

The candidate and policy must also work together. Their combined
scope is limited to 1,024 distinct prefixes. A row may cover a smaller
independent delegation but cannot equal it or lie inside it. These
checks run offline and do not require a live BGP announcement.

Use Git and the exact final CPython release in [`.python-version`](.python-version) as `python3` with pip. From the repository root on macOS arm64 or glibc Linux x86-64:

```bash
./geofeed bootstrap
./geofeed validate
./geofeed check
```

`bootstrap` downloads and installs hash-pinned wheels and actionlint into a new `.tooling/` directory without installing global packages. Rebuild after development dependency changes, including the [workflow parser](docs/adr/0010-workflow-contracts.md). Inspect and move the old directory aside first; setup refuses an existing path, including a partial installation.

`validate` uses the pinned ISO dataset offline. Run `check` in a Git checkout. Its offline suites include [independent generated tests](docs/adr/0020-independent-verification.md). Development tools stay under `.tooling/`. The statement coverage thresholds are mandatory; the bytecode branch figure is diagnostic. See [verification](docs/adr/0005-strict-verification.md#reading-the-measurements) and the [maintenance guide](AGENTS.md#maintenance) for individual test suites.

## Live Audit

This separate check contacts external services. Run it only with approval for network access:

```bash
./geofeed audit --asn 149794
```

The audit and publication commands emit one **version 4** JSON line on stdout. Capture it with the exit status from the same invocation. Older versions are rejected. A warning and a pass both exit 0. A conclusive evaluation can also report a failure. Only two complete, current passes (audit and publication) can support issue closure. Missing output or unfinished work is incomplete.

Each stage reports execution separately from findings. Evaluating six of seven observed prefixes is incomplete even if all six are valid. The [evidence contract](docs/evidence-contract.md) ties work to the accepted prefixes and policy, groups selected feeds without exposing their URLs and compares the observed and evaluated route sets. Receipts can expose contradictions, not prove that a remote request occurred.

An RPKI timeout counts as an attempt only for the observed route in question. Checking another prefix cannot substitute for it. A mismatch between planned and observed routes makes the report incomplete, even when their counts agree.

Check the report's revision before acting on it. Matching route
digests alone do not establish how many routes were checked. A digest
that identifies just one route contradicts a claim of two evaluations.

A valid BGP snapshot with no observed routes produces a warning. It does not prove an outage or successful RPKI validation. A confirmed invalid route can have both an origin and a length finding. Neither can coexist with NotFound for that same evaluation. Treat conflicting diagnoses as disputed evidence, not a reason to change a ROA. See [routing outcomes](docs/adr/0002-independent-validation-and-publication.md#clarification-corroborating-route-evidence).

An `incomplete` result can include a proven failure. For example, one
feed may return an HTTP error while another times out. Check the
retained findings before retrying. Missing proof or lost actionable
detail cannot turn the [final result](docs/evidence-contract.md#producer-finalisation)
into a pass.

To inspect a captured report offline, run
`./geofeed inspect-evidence PATH` with the path to one JSON report.
It shows the recorded outcome and decodes the receipts. A successful
decode is not a fresh audit or permission to close an issue.

## Publication and Limitations

Public checks respect [server retry delays](docs/adr/0019-http-retry-semantics.md),
including on redirects. A wait that cannot fit the check's budget can
leave verification incomplete; it does not establish a byte mismatch.

An initial mismatch shows that the fetched bytes differed. It does
not establish a persistent publication failure. Without a result
after rediscovery, the issue retains the mismatch and marks
publication incomplete. A refreshed mismatch still needs confirmation
of the sweep and revision. An initial match needs final revision
confirmation, but not a second discovery.

Only two passing reports from the same current workflow attempt can close
the tracking issue. Both must account for the [prefixes required by that
revision](docs/adr/0018-policy-obligations.md). The reported URL totals
must fit that policy, but cannot prove which reference served each range.
Check [competing diagnoses](docs/evidence-contract.md#terminal-diagnostic-compatibility)
before acting on them: a shared feed is downloaded once per sweep, even
if several prefixes refer to it. A status error and a byte mismatch
cannot both describe that one response. Similarly, a single address
cannot both fail authorisation and reach reference selection for the
same query. Repeated identical findings count once.

Receivers check the source and severity of [recognised diagnostics](docs/evidence-contract.md#recognised-diagnostics).
For example, an invalid prefix in a downloaded feed is a failure,
not an interoperability warning.

The [publisher checks the evidence again](docs/evidence-contract.md#receiver-assessment)
before it can act. Rerunning it alone cannot reuse a previous attempt's
reports. The [offline tests](docs/evidence-contract.md#cross-layer-checks)
check both accepted and rejected examples. See the
[verification strategy](docs/adr/0014-verification-strategy.md)
for what the automated checks can and cannot establish.

This repository publishes CRLF line endings. Independent feeds using LF remain readable with a warning. [Publication verification](docs/adr/0016-publication-integrity.md) checks the CSV and policy against the same accepted revision. It compares full response bodies with the accepted CSV, allowing up to two hours for convergence. Superseded revisions do not replace newer findings.

All managed feeds must match in the same [polling round](docs/adr/0022-publication-scheduling.md). Before reporting persistent divergence, the verifier refreshes discovery and checks the resulting selection again.

Pull requests run the audit without publication verification. On trusted main runs, a read-only [GitHub revision check](docs/adr/0011-publication-currency.md) confirms that the accepted commit is still current. If GitHub cannot confirm it, verification is incomplete. That alone does not indicate incorrect published bytes.

Live audits run on changes, on request and weekly (Saturday, 12:00 IST). Scheduling is best effort. Trusted runs maintain one tracking issue for warnings, failures and incomplete results. [Issue reporting](docs/adr/0003-issue-reconciliation.md) can fail independently of the audit. The separate Python maintenance workflow is configured to report release drift weekly in its job summary. It cannot upgrade the runtime or raise a geofeed incident.

The geofeed remains unsigned. Missing RDAP geofeed links can permit WHOIS discovery; malformed link evidence cannot. Plaintext WHOIS, limited collector visibility and operator-supplied locations remain limitations. See [the current design and trust boundaries](docs/adr/0002-independent-validation-and-publication.md).

## For AI Agents

Start with [agent instructions](AGENTS.md) and [task state](PLANS.md).
