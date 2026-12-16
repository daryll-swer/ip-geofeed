# AS149794 IP Geofeed

This is the public IPv4 and IPv6 geofeed for **AS149794**. It tells
geolocation providers and network operators which locations we associate
with our IP prefixes and where we deliberately specify no location.

**[Download the geofeed](https://www.daryllswer.com/geofeed)** |
[Raw CSV on GitHub](https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv) |
[Update the feed](#updating-the-geofeed) |
[Understand live checks](#understanding-live-checks)

## How it works

**For consumers:** use [www.daryllswer.com/geofeed](https://www.daryllswer.com/geofeed)
and follow the HTTPS redirect. It points to the raw [geofeed.csv](geofeed.csv)
on the `main` branch. The address stays the same across updates. No software
from this repository is needed to read it.

**For maintainers:** GitHub Actions checks the proposed CSV and shows
what changed from the PR's base revision. It does not query registries or
require a new row in the public download: that file still serves the
previous version until you merge.

Merging into `main` publishes the file without a separate build. Caches
may take time to refresh. GitHub Actions then checks what consumers can
fetch and, separately, which routes RIPE's collectors see originating from
AS149794. You can publish a prefix before announcing it in BGP.

```mermaid
flowchart TD
    A["Edit and validate geofeed.csv"] --> C["Open a pull request"]
    C -->|Offline checks pass| E["Merge into main"]
    E --> F["GitHub serves the CSV"]
    E --> G["Live checks"]
    S["Weekly or manual run"] --> G
    G --> H["Audit registration and routes"]
    G --> I["Verify published bytes"]
    H --> J["Check both results"]
    I --> J
    J -->|Both clean| K["Close issue 14 if open"]
    J -->|Needs attention| L["Reopen or update issue 14"]
```

An obsolete run must leave [issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14)
alone. If notification fails, the issue may be stale. Check the
[Actions results](https://github.com/daryll-swer/ip-geofeed/actions) for the
merged commit. Monitoring never edits the CSV or APNIC records, creates
ROAs, announces routes or rolls back a merge.

## Why APNIC?

Our registration checks are built for AS149794's APNIC records. We use
APNIC's RDAP service and WHOIS database to check both the network and the
AS registrant. That is a choice for this repository, not a requirement of
the geofeed RFCs.

The registry is not a deployment location. An APNIC-registered prefix may
serve Singapore, Europe, the US or multiple sites through global anycast.
Using RIPEstat to observe routes does not require RIPE NCC registration.

**Before adding space registered with ARIN, RIPE NCC, LACNIC or AFRINIC,**
request a review of how to discover its feed and verify its registration
and any lease. Implement and test support for that registry first. A valid
CSV row alone cannot establish that authority.

## Understanding the CSV

The two lines starting with `#` in our file are comments. Each data row
has five fields, including commas for empty values:

| Field | What to enter |
| --- | --- |
| Prefix | IPv4 or IPv6 network in canonical CIDR notation, with host bits clear |
| Country | ISO 3166-1 two-letter code, e.g. `IN` |
| Subdivision | ISO 3166-2 code including the country, e.g. `IN-KA` |
| City | UTF-8 locality name, e.g. `Bengaluru` |
| Postal code | Text. Preserve leading zeroes and existing values. |

A prefix must appear only once. Overlaps are legitimate: the most specific
matching row takes precedence. These are actual entries:

```csv
122.99.126.0/23,,,,
122.99.127.0/24,SG,SG-05,Singapore,627753
2400:7060::/44,,,,
2400:7060:1::/48,SG,SG-05,Singapore,627753
```

The blank aggregates deliberately specify no fixed geography. The IPv6
`/44` overrides the location on the broader `/32`. Only the more specific
exceptions above specify Singapore within those aggregates. Blank fields
are not an anycast flag or an invitation to substitute a head office.

## Updating the geofeed

For maintainers with write access. Run commands from the repository root.
Stop on errors or unexpected changes.

### 1. Create a branch

Start with a clean checkout and a new branch from the latest `origin/main`.

<details>
<summary>Check the remote and create the branch</summary>

```sh
git remote get-url origin
git status --short
```

Confirm the remote is `daryll-swer/ip-geofeed` and the status is empty.
Then run:

```sh
git fetch origin main
git switch --no-track -c update/geofeed origin/main
```

</details>

<details>
<summary>First-time setup or a change to the pinned tools</summary>

Use Git, pip and the final CPython release in [.python-version](.python-version)
as `python3` on macOS arm64 or glibc Linux x86-64. Compare
`python3 --version` with the pin before running:

```sh
./geofeed bootstrap
```

This downloads pinned tools and ISO data into a new `.tooling/` directory.
Reuse a matching environment. If the pins changed, inspect the old
directory and move it aside first. No global tool installation is needed.

</details>

### 2. Edit the CSV

Edit [geofeed.csv](geofeed.csv) as UTF-8. LF and CRLF are both fine in
your editor. Preserve postal text and intentional blank locations. Verify
your right to publish the range and its actual location before adding it.

<details>
<summary>Add, change or remove a row</summary>

These are documentation ranges, **not addresses to publish**:

```csv
192.0.2.0/24,IN,IN-KA,Bengaluru,
2001:db8:1::/48,,,,
```

- **Add:** check the APNIC geofeed reference and, for leased space, the
  supporting route authority. Use four empty fields for no location.
- **Change:** replace the existing row. For example, if that IPv6 range
  moves to Singapore, use `2001:db8:1::/48,SG,SG-05,Singapore,`.
- **Remove:** delete the whole row. Check what a covering prefix would
  then say. Keep a more specific blank row to suppress a parent location.

</details>

### 3. Validate and review

Save your edits and run these commands **before staging**. Do not save
from another editor during validation.

```sh
./geofeed validate
git diff -- geofeed.csv
git diff --check
./geofeed compare --base-revision="$(git rev-parse origin/main)"
./geofeed check
```

Plain `validate` fixes a leading UTF-8 BOM, LF or mixed endings and a
missing final CRLF **only when the corrected file passes validation**.
If a row fails, fix it and rerun. The tool never guesses locations.

Review the actual diff and the comparison's `before` and `after` values.
A missing side (`null`) means an addition or removal. If the comparison
base is unavailable, fetch it and repeat. Continue only after the intended
changes match and the offline checks pass.

For a read-only check, use `./geofeed validate --check` as CI does.
If you staged before a repair, review and stage the corrected file again.

### 4. Submit the pull request

Stage only the CSV, review the staged diff and push your working branch.

<details>
<summary>Stage, review, commit and push</summary>

```sh
git add -- geofeed.csv
git diff --cached --check
git diff --cached
```

Once the staged diff is correct:

```sh
git commit -m "Update AS149794 geofeed locations"
git push -u origin HEAD
```

</details>

[Open a pull request](https://github.com/daryll-swer/ip-geofeed/compare)
against `main`. Explain the changes without private customer details.
Wait for the required `validate` check and review before merging. If
the base moves, update the branch and review the comparison again.

### 5. Verify the merged change

In [Actions](https://github.com/daryll-swer/ip-geofeed/actions), find the
**merged commit**. Confirm **Validate geofeed** passed. In **Live geofeed checks**,
open `audit` and `publication` for the same attempt. Look for
`"outcome":"pass"` and `"complete":true` in both, then check `publish-issue`.
A green job can include a [warning](#what-each-result-means).

<details>
<summary>Compare both public downloads with the merged Git revision</summary>

In Bash or Zsh, capture the revision once:

```sh
git fetch origin main
published_sha=$(git rev-parse --verify 'origin/main^{commit}')
printf '%s\n' "$published_sha"
```

Stop if the SHA differs from the merged commit you are verifying. In the
same shell, require three successful commands and identical SHA-256 hashes:

```sh
set -o pipefail
git show "${published_sha:?Confirm the merged commit first}:geofeed.csv" | shasum -a 256
curl -fsSL --proto '=https' --max-time 60 https://www.daryllswer.com/geofeed | shasum -a 256
curl -fsS --proto '=https' --max-time 60 https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv | shasum -a 256
```

If `main` has moved, check the newer publication separately.

</details>

<details>
<summary>Revert an incorrect publication</summary>

On the merged PR, use **Revert** to propose a protected reversal.
Review its effect on later edits, pass the required checks and verify
the new merged commit as above. Never rewrite history.

</details>

## Understanding live checks

| Workflow | When it runs (IST) | Where to look |
| --- | --- | --- |
| [Validate geofeed](.github/workflows/validate.yml) | PRs into `main` and pushes to `main` | [Validation runs](https://github.com/daryll-swer/ip-geofeed/actions/workflows/validate.yml): CSV, policy, Git comparison and offline checks |
| [Live geofeed checks](.github/workflows/live-audit.yml) | Pushes to `main`, Saturdays at 12:00 or manually on `main` | [Live runs](https://github.com/daryll-swer/ip-geofeed/actions/workflows/live-audit.yml): audit, publication and notification |
| [Python maintenance](.github/workflows/python-maintenance.yml) | Saturdays at 12:30 or manually on `main` | [Maintenance runs](https://github.com/daryll-swer/ip-geofeed/actions/workflows/python-maintenance.yml): advisory Python release summary, no automatic upgrade |

Offline validation downloads tools during setup but does not consult live
network data. Live monitoring first checks the repository, branch and
event. Two independent jobs then check the CSV and policy against the
accepted commit. Both discover the feed addresses from registration data.

### Where the evidence comes from

| Check | Source and decision |
| --- | --- |
| Registration | APNIC RDAP and WHOIS: which registrations cover each IPv4 or IPv6 row? Does the registrant match AS149794's? |
| Geofeed discovery | Each relevant registration: which HTTPS URL identifies the geofeed for that address range? |
| Lease authority | For another registrant's space, check for a supporting route covering the entire row within the lease. Use observed routes, RPKI and, under limited conditions, APNIC Internet Routing Registry (IRR) records. |
| BGP observation | [RIPEstat BGP State](https://stat.ripe.net/docs/data-api/api-endpoints/bgp-state): which distinct prefixes have an observed AS path ending in AS149794? |
| Route authorisation | [RIPEstat RPKI Validation](https://stat.ripe.net/docs/data-api/api-endpoints/rpki-validation): do the validated route origin authorisations (ROAs) permit AS149794 at each observed prefix length? |
| Feed syntax | The audit downloads each distinct selected feed and checks its format. |
| Publication | The publication job compares each downloaded file byte for byte with `geofeed.csv` in the accepted commit. |
| Notification | A separate job uses both results from the same current run and attempt to reconcile [issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14). |

**How URLs are found.** The jobs compare APNIC's Registration Data Access
Protocol (RDAP) records with WHOIS [inetnum](https://www.apnic.net/manage-ip/using-whois/guide/inetnum/)
and [inet6num](https://www.apnic.net/manage-ip/using-whois/guide/inet6num/)
objects. They check covering and more specific registrations and use the
most specific applicable reference for each part of a row. A WHOIS
`geofeed:` attribute (or legacy `remarks: Geofeed` entry) can supply a URL
when RDAP lacks a link. Conflicting records make the check incomplete.

The operator URL is not hardcoded into validation. Each destination and
redirect must pass HTTPS, port 443 and public address checks. If the
bytes differ, publication allows up to two hours for caches to converge.
It repeats discovery and fetches fresh copies before reporting a
persistent mismatch.

**Why the counts differ.** A registration records who holds a range.
A lease can authorise another operator to use it. A CSV row describes
geography, a BGP announcement describes reachability, and a ROA authorises
an origin. None alone establishes the other four.

For example, **nine CSV prefixes and seven observed routes** can be
correct. One announced aggregate can cover several location rows, and
an authorised prefix can be listed before announcement. The audit uses
the latest available RIPE RIS collector snapshot, not every router's
table. It checks observed AS149794 origins even if they have no CSV row.
Neither count is a fixed target.

### What each result means

| Result | Meaning and next step |
| --- | --- |
| Pass | All applicable work completed cleanly. No action needed. |
| Warning | The check completed but needs attention. For example, zero observed origins is not a successful RPKI audit. |
| Failure | The check established a problem. Correct the underlying data, reference or route authorisation. |
| Incomplete | A check could not finish or evidence is unavailable. Inspect the affected job before retrying. |
| Superseded | The revision or run is obsolete. Inspect the newest run instead. |
| Notification failure | The issue writer could not confirm the update. Inspect both live results directly. |

Only two current, complete passes with successful jobs permit automatic
closure. Warnings, failures and missing or incomplete results require
attention. Leave the bot-owned issue body and state alone; use comments
for operator notes. Check both scheduled workflows weekly: a missed run
cannot alert you.

## Troubleshooting

| Symptom | Next step |
| --- | --- |
| CSV rejected | Run `./geofeed validate --check` and follow the diagnostic. For example, replace `192.0.2.0/24,IN` with `192.0.2.0/24,IN,,,` if the other fields are intentionally blank. |
| Missing or conflicting URL | Check the most specific APNIC registration and its parents. Correct the registration, not a URL in code. |
| Registry limit reached | Review candidate size and distinct URLs. A local limit does not mean APNIC is down. |
| No BGP data | Distinguish an empty snapshot (warning) from unavailable observations (incomplete). |
| Invalid or missing ROA | Check AS149794, the announced prefix and permitted maximum length. Do not remove an unrelated CSV row. |
| Published bytes differ | Check the merged SHA, redirect and cache timing. An initial mismatch may clear during convergence. |
| Issue writer failed | Check the two live jobs and issue ownership. A notification failure alone says nothing about the CSV. |

After resolving a problem, an authorised maintainer can choose **Actions >
Live geofeed checks > Run workflow** on `main`. This reruns both checks
and can update issue #14. Do not rerun only the writer.
See [technical troubleshooting](ARCHITECTURE.md#diagnose-in-order).

## Standards and limitations

[RFC 8805](https://www.rfc-editor.org/rfc/rfc8805.html#section-2)
describes UTF-8 CSV with CRLF line endings. Our publication rules also
require a final CRLF, no BOM and five fields without parser warnings.
We reject extra or omitted columns, legacy `ZZ` blanks, noncanonical
IPv6 prefix warnings and embedded commas in city or postal fields.
[Parsing third-party data](https://www.rfc-editor.org/rfc/rfc8805.html#section-2.1.3)
is deliberately more tolerant.

The validator checks prefixes and ISO codes, not city spelling, postal
accuracy or actual deployment. Postal codes are deprecated in RFC 8805;
we retain existing values. Review privacy and consent before publishing
precise details. Providers decide whether and when to use the data.

[RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html) describes
discovery and optional authentication. **This feed is unsigned.** WHOIS
references may arrive over plaintext. HTTPS protects the download.
RPKI route-origin validation does not authenticate the CSV.

## For AI Agents

Start with [agent instructions](AGENTS.md) and the [current checkpoint](PLANS.md).
See the [architecture](ARCHITECTURE.md), [network safety decision](docs/adr/0023-network-safety.md)
and [issue recovery decision](docs/adr/0024-issue-recovery.md) for technical details.
