# AS149794 IP Geofeed

[Download AS149794's geofeed](https://www.daryllswer.com/geofeed) |
[Raw CSV on GitHub](https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv)

AS149794 publishes a list of IPv4 and IPv6 ranges and the locations it
assigns to them. Geolocation providers can use this file to update their
databases. It does not measure where your traffic enters the network.

- **Using the data?** Download the raw CSV for import into a geolocation database.
- **Maintaining a feed?** [Update the CSV](#updating-the-geofeed) and review the changes before merging.
- **Publishing for another network?** [Start with a fork](#publish-your-own-feed). Register the exact URL shown in your fork's Actions summary.

## How it works

The root [geofeed.csv](geofeed.csv) on the default branch is the public
file. Merging a change publishes it. There is no separate upload or build.

A file can be valid and still be hard to find. For example, if you rename
a repository, the address registry might still point to the old URL.
GitHub Actions checks the file and its registration separately:

| When | Check | What success means |
|---|---|---|
| Pull request to the default branch and after merge | **Validate geofeed** | The CSV passes the formatting and ISO checks, and the offline tests and quality checks pass. |
| After publication, weekly and on request | **Verify geofeed registrations** | The closest registration covering each listed range points directly to this repository's raw CSV. |

You can list a prefix before announcing it in BGP. The pull request
does not depend on live registry data or require new rows to appear
in the previous publication. Monitoring never edits your file, changes
a registration or rolls back a merge.

## Updating the geofeed

You can use GitHub without installing Python.

1. **Edit the file.** Start from the latest default branch. Add, change,
   reorder or remove rows in `geofeed.csv`. Save as UTF-8 without a byte
   order mark (BOM), with CRLF at the end of every line, including the last.
2. **Propose the change.** Upload the file at the repository root on a
   new branch. Open a pull request into the publishing repository's default
   branch. Only the intended CSV rows should change.
3. **Review before merging.** Check **Files changed** for removed ranges,
   blank locations and postal codes. Wait for `validate` to pass. For a
   line-ending error, use the [local tools](#optional-local-tools) or
   save again with CRLF and upload the corrected file.
4. **Check the published revision.** After merge, open **Actions >
   Verify geofeed registrations** for that commit. Look for a match on
   every row. [Read the results](#reading-the-registration-check) before
   changing a registration. To undo a bad edit, revert it through a reviewed pull request.

### Writing a row

Use five fields. Keep the commas even when a field is empty. These
examples use documentation addresses, not AS149794's actual ranges:

```csv
# prefix,country_code,region_code,city,postal
192.0.2.0/24,,,,
192.0.2.128/25,SG,SG-05,Singapore,627753
2001:db8::1,IN,IN-KA,Bengaluru,560001
```

| Field | What to enter |
|---|---|
| Prefix | IPv4 or IPv6 network in CIDR notation, or one address. Use compressed, lowercase IPv6 without surrounding spaces. |
| Country | ISO 3166-1 alpha-2, such as `IN` or `SG`, or empty. |
| Region | ISO 3166-2, such as `IN-KA`. If a country is supplied, it must agree. |
| City | Optional text without commas. Check the spelling yourself. |
| Postal | Optional text without commas. Preserve leading zeros and avoid publishing sensitive details. |

**One address, one row.** Use either `2001:db8::1` or `2001:db8::1/128`.
They mean the same thing, so listing both is a duplicate. If you see
`noncanonical-ipv6`, change a spelling such as `2001:0DB8::1` to
`2001:db8::1`. You do not need to add a mask.

**Overlapping ranges are allowed.** A blank location means the operator
supplies no fixed geography for that range. For example, AS149794 leaves
`122.99.126.0/23` and `2400:7060::/44` blank. The more specific entries
locate `122.99.127.0/24` in Bengaluru and `2400:7060:1::/48` in Singapore.
A fork can replace all these rows.

## Publish your own feed

You need a public GitHub.com repository, permission to publish the data
and someone who can update the network registrations. This may be your
address provider. No domain, ASN setting, API key or code change is needed.

1. Fork the repository. Enable GitHub Actions in your fork and check
   [scheduled workflows](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows),
   which GitHub disables by default on public forks. When setting up
   branch protection, require the `validate` check on your default branch.
2. A new fork initially shows AS149794's data and links. Before sharing it,
   [replace the CSV](#updating-the-geofeed), including the operator comment,
   and update the README title, description and download links. Remove any
   link you cannot verify. Target **your fork's default branch**, not the
   upstream project.
3. After merging, open **Actions > Verify geofeed registrations**.
   Copy **Expected registration URL** from the run summary. The first
   check can fail until your registry records point to the new file.
4. Set the geofeed reference on the **Covering registration** shown for
   each row. Several rows can share one registration. Use `geofeed:`
   where supported, or ask the provider managing that record.
5. Allow time for the update to appear. Select **Run workflow** on the
   default branch and confirm every row matches.

For example, `example/network` with default branch `production` would register:

```text
https://raw.githubusercontent.com/example/network/production/geofeed.csv
```

Changing the owner, repository name or default branch changes this URL.
The check requires an exact match. A custom domain that redirects to the
CSV, a link to the GitHub file viewer or a URL tied to a commit will fail.

## Reading the registration check

The job runs on pushes to the default branch, on Saturdays at 06:30 UTC
(12:00 IST) and when run manually on the default branch. The separate
**Python maintenance** job checks the interpreter version on Saturdays
at 07:00 UTC (12:30 IST).

The prefix determines the registry, not the country in the CSV. The
checker uses IANA's IPv4 and IPv6 tables to find the starting regional
Internet registry (AFRINIC, APNIC, ARIN, LACNIC or RIPE NCC). It looks up
the network through RDAP and WHOIS and selects the **smallest registered
range covering the entire row** before looking for a geofeed link.

For example, if you list `192.0.2.0/25`:

- If the closest registration is a /24, put the URL on that /24.
- If the /25 has its own registration, it needs its own link. The checker
  does not look for a missing link on a parent.
- A /26 within it can point elsewhere. It is checked separately only if
  you list it in this CSV. IPv6 works the same way.

Either source can provide an unambiguous link at the selected range.
The checker never visits the registered URL, so a match does not prove
that the download works.

| Result | What to do |
|---|---|
| Match | No registration change needed. |
| Missing | Both lookups returned covering records but the selected range lacks a link. Add it there. |
| Mismatch | Compare the record with the expected URL. Correct it or remove a row that belongs exclusively to another feed. |
| Conflict | Ask the registry or provider to resolve contradictory ranges or references. |
| Incomplete | Check availability, coverage or a pending registry transfer and retry. Do not assume the link is missing. |

A WHOIS response mixing records and a service error can be incomplete.
An unconfirmed transfer is also incomplete because the old registry's
link may be stale. Any result other than a full set of matches fails
the job. Check the Actions summary and configure
[Actions failure notifications](https://docs.github.com/en/subscriptions-and-notifications/how-tos/managing-github-actions-notifications).
Check weekly that the run actually took place. GitHub can disable
schedules on inactive public repositories.

## Optional local tools

Use the CPython version in [.python-version](.python-version) as `python3`
on Apple Silicon macOS or glibc Linux x86-64. Run commands from the checkout root.

**Before first setup or a refresh**, check that `python3 --version` matches
the pin and that `python3 -IB -W error -m pip --version` works. Bootstrap
needs that interpreter's `pip`. If either check fails, stop before moving
any existing environment.

**First setup:** run `./geofeed bootstrap` once to create `.tooling/` for
this checkout. You do not need to repeat it for each CSV edit.

**After a toolchain change or interrupted setup:** bootstrap refuses to
overwrite an existing `.tooling` path. Stop processes using the environment
and inspect it. If it is a link, an unexpected file or contains unfamiliar
data, stop. Otherwise move the directory to an unused backup location
outside the checkout. Run `./geofeed bootstrap` again, then `./geofeed check`.
Keep the backup until verification passes. To recover, inspect and move
any partial replacement aside first. Restore the backup at its original
path with the matching toolchain.

**Before staging an edit**, fetch the latest default branch from `origin`.
If `origin/HEAD` is missing or stale, run `git remote set-head origin --auto`
after fetching. Save your edits and pause auto-save, then run:

```sh
./geofeed validate
git diff -- geofeed.csv
./geofeed compare --base-revision="$(git rev-parse --verify 'origin/HEAD^{commit}')"
./geofeed check
```

Plain `validate` repairs a leading BOM, LF or mixed line endings and a
missing final CRLF only after the candidate passes validation. It never
rewrites IP addresses, guesses missing fields or fixes invalid UTF-8.
Use `./geofeed validate --check` for a read-only check, especially if
another process may save the file. A concurrent save could be overwritten.

Comparison is advisory. If the earlier revision is unavailable, check the
Git diff yourself. To query registries from this checkout, run
`./geofeed check-registrations`. It derives the expected URL from the
GitHub HTTPS or SSH `origin` and cached `origin/HEAD`, not your working branch.

## Standards and limits

- [RFC 8805](https://www.rfc-editor.org/rfc/rfc8805.html#section-2.1.1)
  defines the fields. The five-field, CRLF and IPv6 spelling checks are
  publication rules here. Postal codes are deprecated but preserved.
  The ISO data checks countries and subdivisions, not cities or postcodes.
  The operator is responsible for accuracy and consent.
- [RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html#section-3)
  describes registration references and [RFC 9877](https://www.rfc-editor.org/rfc/rfc9877.html)
  defines RDAP geofeed links. This direct-link check is stricter than
  [consumer discovery](https://www.rfc-editor.org/rfc/rfc9632.html#section-4),
  which can find a reference on a broader registration.
- The checker accepts at most 1,024 listed prefixes. It does not enumerate
  unlisted children, verify signatures, establish ownership or lease rights,
  check BGP or ROAs, or measure adoption by geolocation providers.

## For AI Agents

Start with [AGENTS.md](AGENTS.md), then [PLANS.md](PLANS.md) for the
verified checkpoint and next action. [ARCHITECTURE.md](ARCHITECTURE.md)
maps the checks to code and tests.
