# AS149794 IP Geofeed

This repository publishes the IPv4 and IPv6 geolocation feed for **AS149794**.
It tells geolocation providers and network operators which locations to
associate with our address ranges, including where we specify no location.

**[Operator URL](https://www.daryllswer.com/geofeed)** |
[Raw CSV on GitHub](https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv) |
[Update the feed](#updating-the-geofeed) |
[Check monitoring](#validation-and-monitoring)

## What is this repository?

The public data is [geofeed.csv](geofeed.csv). If you consume geofeeds,
use the operator URL and follow its HTTPS redirect. You do not need to
install anything. The raw URL follows `main` rather than a particular
commit, so the download address stays the same after an update.

The rest of the repository helps maintainers catch mistakes before
publication and detect problems afterwards. A geofeed does not announce
routes, change APNIC records or force a provider to update its database.

## How it works

1. **Before publication**, a pull request checks the proposed CSV and
   policy locally. It shows the location changes for review. A new prefix
   need not already appear in the public download or the BGP table.
2. **Merging publishes the file.** GitHub serves the CSV from `main`.
   There is no build or separate deployment step. Caches may lag.
3. **After publication**, GitHub Actions discovers the applicable URLs
   from APNIC, checks registration and routing evidence, and compares the
   downloaded files with the accepted Git revision. Monitoring reports
   problems; it never edits the feed or rolls back a merge.

## Understanding the CSV

Each data row has five comma-separated fields. The two lines beginning
with `#` in this file are comments, not data or a spreadsheet header.

| Field | What to enter |
| --- | --- |
| Prefix | Canonical IPv4 or IPv6 network in CIDR notation, with no host bits set |
| Country | ISO 3166-1 two-letter code, e.g. `IN` |
| Subdivision | ISO 3166-2 code including the country, e.g. `IN-KA` |
| City | UTF-8 locality name, e.g. `Bengaluru` |
| Postal code | Text, including any leading zeroes. Preserve existing values. |

Keep commas for empty fields. A prefix must appear only once. A smaller
range inside a larger one **is not a duplicate**: the most specific
matching row is the preferred location. For example, these are live rows:

```csv
122.99.126.0/23,,,,
122.99.127.0/24,SG,SG-05,Singapore,627753
2400:7060::/44,,,,
2400:7060:1::/48,SG,SG-05,Singapore,627753
```

The two aggregates intentionally assert no fixed location. The more
specific ranges identify Singapore. In particular, the blank IPv6
`/44` also overrides the broader `/32` entry. Do not fill the blanks
with a head office location. They do not encode an anycast flag.

## Updating the geofeed

The steps below are for maintainers with write access to this repository.
Use Git, the final CPython version in [.python-version](.python-version)
as `python3`, and pip. Supported development hosts are macOS arm64 and
glibc Linux x86-64. Run commands from the repository root.

### 1. Start from the current publication

Confirm that `origin` points to this repository and that the working tree
is clean. Stop if you have unrelated edits. Use a new branch name for
each update.

```sh
git remote get-url origin
git status --short
git fetch origin main
git switch --no-track -c update/geofeed origin/main
```

On first use, compare `python3 --version` with the pin, then run:

```sh
./geofeed bootstrap
```

Bootstrap downloads pinned tools and data into a new `.tooling/`
directory. Skip it for an existing, matching environment. If the pins
have changed, inspect the old environment and move it aside before
bootstrapping again. No global tool installation is needed.

### 2. Edit only the intended rows

Save your edits as **UTF-8**. Your editor can use LF or CRLF. The local
validation step below takes care of the publication line endings before
you stage the file. Avoid spreadsheet conversions of postal codes and
IPv6 addresses.

These examples use documentation ranges, **not addresses to publish**:

```csv
192.0.2.0/24,IN,IN-KA,Bengaluru,
2001:db8:1::/48,,,,
```

- **Add** a row only for a range you are authorised to publish. Check the
  applicable APNIC reference and, for leased space, the supporting route
  authority. Use the actual deployment location or leave it unlocated.
- **Modify** an existing row in place. For example, if the IPv6 range
  moves to Singapore, replace its row with
  `2001:db8:1::/48,SG,SG-05,Singapore,`.
- **Remove** the whole row when withdrawing an entry. Check what a
  covering prefix would then say. To suppress a covering location, keep
  the more specific prefix with four empty fields instead.

### 3. Review and validate offline

From the repository root, run **`./geofeed validate` before staging**.
It removes a leading UTF-8 byte order mark (BOM), converts LF or mixed
LF/CRLF to CRLF and adds a missing final CRLF. It writes the local
`geofeed.csv` only if the repaired file passes validation and its bytes
actually change. Save and close any concurrent edits first.

```sh
./geofeed validate
git diff -- geofeed.csv
git diff --check
./geofeed compare --base-revision="$(git rev-parse origin/main)"
./geofeed check
```

For a **read-only** check use `./geofeed validate --check`. This is what
CI runs: it rejects uncorrected bytes rather than fixing a temporary
checkout. Automatic repair is disabled when `CI` or `GITHUB_ACTIONS` is
set, even to an empty value. Explicit paths, policy overrides and
`compare` never repair files. If you already staged the CSV, review and
stage it again after a repair.

Validation checks CSV structure, prefixes, country and subdivision codes.
It does not rewrite spaces, insert missing commas, check city spellings
or verify postal codes. Review warnings about omitted or extra fields:
a misplaced comma can move values into the wrong column. Invalid UTF-8
and isolated carriage returns need manual correction.

Review each `before` and `after` value. A missing side (`null`) means an
addition or removal. A byte-only change may be a comment or formatting
change. Comparison is advisory: if the base is unavailable, fetch it and
repeat the comparison. Resolve unexpected warnings and failed checks
before continuing. A valid ISO code does not prove a location is correct.

### 4. Submit a pull request

```sh
git add -- geofeed.csv
git diff --cached --check
git diff --cached
git commit -m "Update AS149794 geofeed locations"
git push -u origin HEAD
```

[Open a pull request](https://github.com/daryll-swer/ip-geofeed/compare)
against `main`. Explain which ranges changed and why, without publishing
private customer information. Review the final diff and wait for the
required `validate` check. If the base changes, update the branch and
review the comparison again. Do not push directly to `main`.

### 5. Verify the merged change

Find both main-push workflows in [Actions](https://github.com/daryll-swer/ip-geofeed/actions)
for the **merged commit**. Inspect both live results and the issue writer,
not just the PR check. To compare downloads with the current publication
using Bash or Zsh, curl and shasum, capture the merged revision once:

```sh
git fetch origin main
published_sha=$(git rev-parse --verify 'origin/main^{commit}')
printf '%s\n' "$published_sha"
```

Stop on any error or if the printed SHA differs from the merged commit
you are verifying. Continue in the **same shell** so a later fetch cannot
change the reference bytes:

```sh
set -o pipefail
git show "${published_sha:?Confirm the merged commit first}:geofeed.csv" | shasum -a 256
curl -fsSL --proto '=https' --max-time 60 https://www.daryllswer.com/geofeed | shasum -a 256
curl -fsS --proto '=https' --max-time 60 https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv | shasum -a 256
```

Require three successful commands and identical hashes. If `main` moved,
compare against the newer publication separately. For an incorrect
published edit, use **Revert** on the merged PR to propose a reversal,
review its effect on later changes, then repeat the protected checks and
verification. Never rewrite the branch history.

## Validation and monitoring

| Workflow | When | What to look for |
| --- | --- | --- |
| [Validate geofeed](.github/workflows/validate.yml) | PRs targeting `main` and pushes to `main` | CSV, policy, comparison, offline tests and quality checks. Setup downloads dependencies; validation does not query live registries. |
| [Live geofeed checks](.github/workflows/live-audit.yml) | Main pushes, manual runs on `main`, Saturdays at 12:00 IST | Audit, publication and notification results for the same revision and attempt. |
| [Python maintenance](.github/workflows/python-maintenance.yml) | Saturdays at 12:30 IST or manually on `main` | Advisory release summary. No automatic upgrade. |

**Audit** checks APNIC registration and selected feed syntax. Separately,
it checks RPKI origin authorisation for each distinct prefix observed
originating from AS149794 in RIPEstat `bgp-state`. Registration, inclusion
in the CSV and an observed announcement are three different things.

**Publication** checks every selected managed URL against the exact CSV
bytes. It allows up to two hours for convergence and refreshes discovery
before concluding that a mismatch persists.

**[Issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14)** tracks
warnings, failures and incomplete checks. Two clean, current jobs from
one run attempt allow the bot to close it. Leave the bot-owned body and
state alone; use comments for operator notes.

**Weekly:** confirm both scheduled workflows actually ran. Check the job
results even when the issue is closed. A missing run cannot notify you.

## Troubleshooting

| Symptom | Next step |
| --- | --- |
| CSV rejected | Diagnose with `./geofeed validate --check`. Check the reported line, encoding, country/subdivision pair, network boundary and duplicate prefixes. Use plain `./geofeed validate` to repair formatting only when editing the local feed. |
| APNIC reference missing | Inspect the most specific applicable registration and its parents. Do not hardcode a URL in the validator. |
| Registry limit reached | Check candidate size or the number of distinct selected URLs. This is a local safety limit, not proof of an APNIC outage. |
| No observed origins | A valid empty snapshot is a warning, not an RPKI pass. An unavailable snapshot means the audit is incomplete. |
| Invalid or missing route authorisation | Check the actual announced prefix length, AS149794 and the covering ROA. Do not remove an unrelated CSV row. |
| Published bytes differ | Check the accepted commit, redirect and caches. Distinguish an initial observation from a confirmed mismatch. |
| Issue writer failed | Inspect both live jobs and the bot-owned issue. A notification failure says nothing about the correctness of the CSV. |

After fixing a notification problem, an authorised maintainer can select
**Actions > Live geofeed checks > Run workflow**, choose `main`, then
**Run workflow**. This runs both checks again and may update issue #14.
Do not rerun just the writer. For detailed diagnostics see
[execution and troubleshooting](ARCHITECTURE.md).

## Standards and limitations

[RFC 8805, Section 2](https://www.rfc-editor.org/rfc/rfc8805.html#section-2)
describes the CSV format. Postal codes are deprecated; we retain existing
values. Review accuracy, privacy and consent before publishing precise
information. The format uses UTF-8 and CRLF. We also require a final
CRLF and no BOM in the committed CSV.

[RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html) describes discovery
and optional feed authentication. **This feed is unsigned.** WHOIS
references can arrive over plaintext. HTTPS protects the download;
route-origin validation does not authenticate the CSV. Route collectors
see only part of the Internet. Downstream providers decide whether and
when to use the data.

## For AI Agents

Start with [agent instructions](AGENTS.md) and the [current checkpoint](PLANS.md).
See the [architecture](ARCHITECTURE.md), [network safety decision](docs/adr/0023-network-safety.md)
and [issue recovery decision](docs/adr/0024-issue-recovery.md) for technical details.
