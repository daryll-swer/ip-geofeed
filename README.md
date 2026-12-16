# AS149794 IP Geofeed

AS149794 publishes a CSV file for geolocation providers and network
operators. It lists the locations associated with IPv4 and IPv6 prefixes
and identifies ranges with **no fixed location**.

**[Download the geofeed](https://www.daryllswer.com/geofeed)** |
[Direct CSV on GitHub](https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv) |
[Update the feed](#updating-the-geofeed) |
[Check a monitoring result](#understanding-live-checks)

For recurring downloads, use [www.daryllswer.com/geofeed](https://www.daryllswer.com/geofeed).
It redirects to the raw [geofeed.csv](geofeed.csv) on `main`. The URL
stays the same across updates. No installation is needed.

## Why publish a geofeed?

An address block can be registered in one country and used in another.
An allocation can also serve several sites through anycast. A database
that uses the registrant's postal address for the whole block can place
users in the wrong country. The feed lets AS149794 publish a different
location for a smaller range, or leave that range unlocated.

**Why check anything beyond the CSV?** A syntax check cannot detect
a stale registry link, a route authorisation problem or an old download.

| Operational question | Why this source matters |
| --- | --- |
| Can a provider find the right file? | After a transfer, an [APNIC registration](#why-apnic) could still point to the previous operator. Testing only the new URL would miss that. |
| Are the announced routes authorised? | [RIPEstat](#why-ripestat) shows which routes collectors see from AS149794 and checks whether the origin and prefix length are authorised. |
| Is the approved change public? | A cache could still serve yesterday's file. The [download check](#what-do-consumers-actually-download) compares the file at the registered URL with the merged CSV. |

Those records can change independently of the CSV, so the checks also
run weekly, even when nobody edits the file.

## How it works

GitHub Actions checks the proposed file offline and compares it with the
previous revision. Requiring the new row in the public file at this point
would block every addition: that URL still serves the old revision.
There is also no need to announce a prefix in BGP before listing it.

Merging into `main` publishes the CSV without a build or upload step.
GitHub Actions then runs two jobs in parallel: one audits registrations
and routes; the other checks the public download against that commit.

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

The notification job checks that the run is current before updating
[issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14) and checks
again afterwards because `main` can change during the update. If the run
is superseded or notification fails, check the latest [Actions results](https://github.com/daryll-swer/ip-geofeed/actions).
Monitoring never edits the CSV or APNIC records, creates route origin
authorisations (ROAs), announces routes or rolls back a merge.

## Why APNIC?

AS149794 and the address space this workflow supports are registered
with APNIC. That makes APNIC the starting point for checking who holds
each range and which geofeed a consumer would find. The registry does
not dictate geography: an APNIC block can serve Singapore, Europe, the US
or several regions at once.

The live jobs look up each CSV prefix through APNIC's Registration Data
Access Protocol (RDAP) service and WHOIS. They compare covering and more
specific [IPv4 `inetnum`](https://www.apnic.net/manage-ip/using-whois/guide/inetnum/)
and [IPv6 `inet6num`](https://www.apnic.net/manage-ip/using-whois/guide/inet6num/)
records with RDAP and check the address holder against the ASN holder.
For each part of the range, the most specific applicable geofeed
reference wins. A WHOIS `geofeed:` or legacy `remarks: Geofeed`
entry can supply the URL when RDAP has no link. Conflicting records make
the check incomplete. Both live jobs follow the registered URL rather than
assuming it matches the link at the top of this page. Local `validate`
does not contact APNIC.

**Leased space:** if the registrants differ, the operator needs evidence
authorising AS149794 for a prefix covering the whole row within the lease.
A validated ROA can support a lease before any route is visible. An APNIC
Internet Routing Registry (IRR) route object can also support a lease
if RPKI returns NotFound and no evidence contradicts it. It cannot override
an Invalid or unavailable result. This [lease policy](docs/adr/0023-network-safety.md#registration-and-leases)
does not exempt an observed route from the [RPKI audit](#why-ripestat).

APNIC-only verification is a repository choice, not an RFC requirement.
Before adding a range registered with ARIN, RIPE NCC, LACNIC or AFRINIC,
have that registry's discovery, holder and lease checks reviewed,
implemented and tested. Using RIPEstat for BGP does not require a RIPE NCC
registration.

## Understanding the CSV

Lines beginning with `#` are comments. Keep all five fields in each data
row, including the commas around empty values.

| Field | Example | Meaning |
| --- | --- | --- |
| Prefix | `103.176.189.0/24` | Canonical IPv4 or IPv6 network, with host bits clear |
| Country | `IN` | ISO 3166-1 two-letter code |
| Subdivision | `IN-KA` | ISO 3166-2 code including the country |
| City | `Bengaluru` | UTF-8 locality name |
| Postal code | `560001` | Text, including any leading zeroes |

The same prefix cannot appear twice. Overlapping networks are intentional:
the **most specific matching row** applies. These rows are from the feed:

```csv
122.99.126.0/23,,,,
122.99.127.0/24,SG,SG-05,Singapore,627753
2400:7060::/32,IN,IN-ML,Shillong,793001
2400:7060::/44,,,,
2400:7060:1::/48,SG,SG-05,Singapore,627753
```

- **IPv4:** `122.99.126.0/23` has no fixed location. Its second half,
  `122.99.127.0/24`, specifies Singapore.
- **IPv6:** the `/32` specifies Shillong. Within it, the blank `/44` clears
  that location, and the `/48` inside the `/44` specifies Singapore.
  Removing the blank row would make the parent location apply again
  wherever no more specific row matched.

Blank fields are not an anycast flag. Do not fill them with a head office
address to satisfy a map or a database.

## Updating the geofeed

Run the commands from the checkout root. Stop on errors or unexpected
changes. Only maintainers with write access should publish.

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
as `python3` on macOS arm64 or glibc Linux x86-64. Check that
`python3 --version` matches the pin, then run:

```sh
./geofeed bootstrap
```

This downloads pinned tools and ISO data into a new `.tooling/` directory.
Reuse a matching environment. If the pins changed, inspect the old
directory and move it aside first. No global tool installation is needed.

</details>

### 2. Edit the CSV

Edit [geofeed.csv](geofeed.csv) as UTF-8. Confirm the right to publish each
range and check its location against the deployment. Preserve postal text
and intentional blank locations. Local validation can repair line endings.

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

Save the file and run these commands **before staging**. Avoid concurrent edits.

```sh
./geofeed validate
git diff -- geofeed.csv
git diff --check
./geofeed compare --base-revision="$(git rev-parse origin/main)"
./geofeed check
```

Only plain `./geofeed validate` at the checkout root outside CI repairs
formatting. It removes a leading UTF-8 BOM, normalises LF or mixed endings
and adds a missing final CRLF **only if the resulting file is valid**.
Fix any reported row error and retry. The tool never guesses geography.

Use `./geofeed validate --check` to inspect without writing. With an
explicit file or policy, outside the checkout root, or in CI, `validate`
also runs read-only. It requires CRLF even on the last line.

Check the actual diff and the comparison's `before` and `after` values.
A `null` on one side marks an addition or removal. If the base revision
is unavailable, fetch it and repeat. Continue only when the changes are
intentional and the offline checks pass. Restage any file repaired after
staging.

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

Find the merged commit in [Actions](https://github.com/daryll-swer/ip-geofeed/actions).
Confirm **Validate geofeed** passed. In **Live geofeed checks**, check
that both `audit` and `publication` report a complete pass in the same
attempt, then check `publish-issue`. A green job can still have a
[warning](#what-each-result-means). See [how to read the logs](ARCHITECTURE.md#diagnose-in-order).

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

### Why RIPEstat?

APNIC can identify the registered holder, but registration does not show
which routes other networks receive. The audit uses RIPE NCC's
[RIPEstat BGP State](https://stat.ripe.net/docs/data-api/api-endpoints/bgp-state)
(`bgp-state`) to see the latest snapshot from Routing Information Service
(RIS) collectors. It counts each distinct prefix whose AS path ends in
AS149794 once, even if many peers report it. This is a sample of Internet
routing, not every router's current table.

The audit checks each of those routes with
[RIPEstat RPKI Validation](https://stat.ripe.net/docs/data-api/api-endpoints/rpki-validation)
(`rpki-validation`).
Does a validated ROA permit AS149794 to originate that prefix **at that
length**? A ROA for a `/23` with `maxLength` 23 does not by itself
authorise either `/24`. **Invalid** means covering authorisations exist
but none permits this announcement. **NotFound** means none covers the
prefix. Both fail this operator's audit. An unavailable lookup makes the
audit incomplete.

These example ranges illustrate which prefixes get a live origin check:

| Example | Listed in CSV? | Observed from AS149794? | Live RPKI audit |
| --- | --- | --- | --- |
| `192.0.2.0/24` | Yes | Yes | Check the `/24` |
| `198.51.100.0/24` | Yes | No | No check solely because it is listed |
| `203.0.113.0/24` | No | Yes | Check the `/24` even without a row |

Nine CSV rows and seven observed routes can be entirely correct. One
announcement can cover several locations, and a row can precede a route.
Neither count is a target.

### What do consumers actually download?

Both live jobs independently discover the URLs from APNIC. Every
destination and redirect must use HTTPS on port 443 and resolve to public
addresses. The `audit` job checks the syntax of each distinct selected
feed. A previous version can still be valid CSV, so `publication` compares
the full download byte for byte with `geofeed.csv` in the merged commit.

The publication check allows up to two hours for caches to catch up.
Before reporting a persistent mismatch, it looks up the links again and
downloads fresh copies. It also confirms that the commit is still current
before reporting success.

### What each result means

| Result | Meaning and next step |
| --- | --- |
| Pass | All applicable work completed cleanly. No action needed. |
| Warning | The check completed but needs attention. For example, zero observed origins is not a successful RPKI audit. |
| Failure | The check established a problem. Correct the underlying data, reference or route authorisation. |
| Incomplete | A check could not finish or evidence is unavailable. Inspect the affected job before retrying. |
| Superseded | The revision or run is obsolete. Inspect the newest run instead. |
| Notification failure | The issue writer could not confirm the update. Inspect both live results directly. |

Only two complete passes from successful jobs in the same current run
and attempt allow the bot to close [issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14).
A warning, failure, missing result or incomplete check calls for reopening
or updating that issue. Use comments for operator notes; leave the bot's
description and issue state intact. Check both scheduled workflows weekly.
A run that never starts cannot send an alert.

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
describes the UTF-8 CSV format and CRLF line endings. This publication
also requires five fields, no BOM, a final CRLF and no row warnings.
Omitted or extra fields, legacy `ZZ` blanks, noncanonical IPv6 warnings
and embedded commas in city or postal fields are rejected.
[Interoperable parsing](https://www.rfc-editor.org/rfc/rfc8805.html#section-2.1.3)
of historical and third-party feeds is more tolerant.

The validator checks prefix syntax and uses pinned ISO data for country
and subdivision codes. The operator remains responsible for city names,
postal accuracy and actual deployment. RFC 8805 deprecates postal codes;
AS149794 retains existing values. Review privacy and consent before
publishing precise details. Providers decide whether and when to use the data.

[RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html) describes
discovery and optional authentication. **This feed is unsigned.** WHOIS
references may arrive over plaintext. HTTPS protects the download.
RPKI route-origin validation does not authenticate the CSV.

## For AI Agents

Start with [agent instructions](AGENTS.md) and the [current checkpoint](PLANS.md).
See the [architecture](ARCHITECTURE.md), [network safety decision](docs/adr/0023-network-safety.md)
and [issue recovery decision](docs/adr/0024-issue-recovery.md) for technical details.
