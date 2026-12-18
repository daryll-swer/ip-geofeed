# AS149794 IP Geofeed

AS149794 publishes the locations of its IPv4 and IPv6 prefixes in a
[geofeed](geofeed.csv). IP geolocation services can use this CSV to
update their databases. It is a statement by the network operator, not a
measurement of where traffic enters the network.

**AS149794 downloads:** [Operator link](https://www.daryllswer.com/geofeed) |
[Raw CSV on GitHub](https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv)

**Publishing your own feed?** [Start with a fork](#publish-your-own-feed).
The links above belong to AS149794. Do not register them for your network.

## How it works

The file on the repository's default branch is the publication. Merging
a CSV edit changes the public file without a build or upload step.

A valid CSV can still go undiscovered. For example, after a repository
rename, the registry might still point consumers at the old name. Two
checks address these different problems:

- **Validate geofeed** checks proposed edits offline, including the CSV
  bytes and ISO codes. It does not require the new data to be published,
  registered or announced in BGP before merging.
- **Verify geofeed registrations** looks up each listed prefix after
  publication. It checks whether the applicable registry record points
  to the exact raw URL of this repository's CSV. It never visits the
  URL in that record. A match does not prove the file is reachable.

## Publish your own feed

Use a **public GitHub.com repository**. You need a valid CSV, permission
to publish the data and a way to change the applicable registry records,
possibly through your address provider. No ASN setting, domain, API key,
local Python installation or changes to code or workflows are required.

1. Fork the repository. In the fork's **Actions** tab, enable workflows
   and check that scheduled runs are enabled. See
   [GitHub's fork defaults](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows).
2. Replace the entire root `geofeed.csv`, including the operator comment,
   with your own rows. Upload a file that preserves UTF-8 and CRLF, or
   use the [optional local tools](#optional-local-tools). Open the pull
   request against **your fork's default branch**, not the upstream project.
3. Review the CSV diff and the `validate` result. Merge only when both
   are correct. Configure your own branch protections if required.
4. Open **Actions > Verify geofeed registrations** in your fork. The run
   summary shows **Expected registration URL**. Copy it exactly. A first
   run can fail until your registrations are updated.
5. Register that URL on the network shown in **Covering registration**
   for each row. Several rows can share one registration. Where the
   registry uses an attribute, set `geofeed:` to that value. For rented
   space, ask the party managing the registration. After propagation,
   select **Run workflow** on the default branch. Check every row matches.

For example, a fork called `example/network` with default branch `production`
would register:

```text
https://raw.githubusercontent.com/example/network/production/geofeed.csv
```

Changing the owner, repository name or default branch changes the expected
URL. A redirect, custom domain, commit-specific URL or link to GitHub's
file viewer is **not** an exact match. This is the repository's monitoring
policy, not an RFC requirement.

## Updating the geofeed

Edit only [geofeed.csv](geofeed.csv) on a branch. Add, change, reorder or
remove rows as needed. Use five comma-separated fields, including commas
for empty values. Save as UTF-8 without a BOM, with CRLF after every line.

```csv
# prefix,country_code,region_code,city,postal
192.0.2.0/24,,,,
192.0.2.128/25,SG,SG-05,Singapore,627753
2001:db8::/32,IN,IN-KA,Bengaluru,560001
```

These are documentation prefixes for illustrating syntax only.

| Field | What to enter |
|---|---|
| Prefix | IPv4 or IPv6 network in CIDR notation, or a single address. Use canonical IPv6 notation. |
| Country | ISO 3166-1 alpha-2, such as `IN` or `SG`, or empty. |
| Region | ISO 3166-2, such as `IN-KA`. If a country is supplied, it must agree. |
| City | Optional UTF-8 text without commas. Check the spelling yourself. |
| Postal | Optional text. Keep leading zeros. Do not publish sensitive location detail. |

A blank location means no fixed location is supplied. Do not fill it with
an office address. More-specific rows are allowed; identical prefixes,
including alternative spellings of the same address, are not.

For example, AS149794 leaves `122.99.126.0/23` and `2400:7060::/44` blank
and lists `122.99.127.0/24` and `2400:7060:1::/48` separately for Singapore.
These are operator choices, not data required in a fork.

Review the diff before merging, including removed prefixes, blank fields
and postal codes. Afterwards, inspect the registration summary. To undo
an incorrect publication, revert the data change through a reviewed PR.
Monitoring never rewrites the file, changes registry records or rolls back
a merge.

### Optional local tools

For automatic formatting or local development, use the CPython version in
[.python-version](.python-version) as `python3` on Apple Silicon macOS or
glibc Linux x86-64. From the checkout root, run `./geofeed bootstrap`
once and again after toolchain changes. Tools live in `.tooling/`.

Before staging an edit:

```sh
./geofeed validate
git diff -- geofeed.csv
./geofeed compare --base-revision="$(git rev-parse --verify 'origin/HEAD^{commit}')"
./geofeed check
```

Save your edits and pause auto-save before running plain `validate`. It
repairs a leading UTF-8 BOM, LF or mixed endings and a
missing final CRLF only if the resulting data is valid. It never guesses
missing fields or repairs invalid UTF-8. `validate --check` and CI only
inspect the bytes. Use `--check` if another process might save the file
during repair: a simultaneous save could be overwritten.

Comparison is advisory and reads the previous Git
revision; fetch the latest default branch before comparing.

To check registrations locally, run `./geofeed check-registrations`.
The tool uses the GitHub HTTPS or SSH `origin` and the cached `origin/HEAD`,
not your feature branch. If the default branch is missing or stale, run
`git fetch origin` and `git remote set-head origin --auto`. A local edit
does not publish anything.

## Reading the registration check

The job runs on default-branch pushes, Saturdays at 06:30 UTC (12:00 IST)
and manual runs on the default branch. The separate Python maintenance
job checks the interpreter pin on Saturdays at 07:00 UTC (12:30 IST).

IANA's IPv4 and IPv6 bootstrap tables identify the starting registry:
AFRINIC, APNIC, ARIN, LACNIC or RIPE NCC. This depends on the prefix,
not the country in the CSV. The checker examines network records from
RDAP and WHOIS. Either can supply an unambiguous reference, even if the
other service is unavailable. A WHOIS reply with both network records
and a service error is **Incomplete**: a closer registration could be
missing. An unconfirmed transfer between registries is also **Incomplete**
because a link at the old registry may be stale.

For each CSV row, the checker selects the **smallest registered range
covering the entire prefix** before it looks for a link. Only a reference
on that range counts. Ranges covering only part of the row cannot
supply or override its link. The checker never queries parent records
for a missing link.

For example, suppose you list `192.0.2.0/25`:

- If the closest registration is `192.0.2.0/24`, put the URL on that /24.
- If the /25 has its own registration, it needs its own reference. A
  matching URL on the /24 cannot fill in a missing one on the /25.
- A /26 inside the /25 may point elsewhere. It is checked separately
  only if you also list it in this CSV. IPv6 works the same way.

| Result | What to do |
|---|---|
| Match | No registration change needed. |
| Missing | Both lookups returned records but the selected range has no link. Add it there. |
| Mismatch | Compare the record with the expected URL. Correct it or remove a row belonging to a different feed. |
| Conflict | Resolve contradictory references or ranges with the registry or provider. |
| Incomplete | Evidence is insufficient, for example one source is unavailable and the other has no link. Check availability, referrals and formats, then retry. |

Anything other than a complete set of matches fails the job. Check the
Actions summary, not an issue tracker. Configure
[Actions failure notifications](https://docs.github.com/en/subscriptions-and-notifications/how-tos/managing-github-actions-notifications)
and periodically confirm scheduled runs actually occurred. GitHub can
disable schedules on inactive public repositories.

## Standards and limits

- [RFC 8805](https://www.rfc-editor.org/rfc/rfc8805.html#section-2.1.1)
  specifies the data fields. Postal codes are deprecated but preserved;
  the operator remains responsible for accuracy and consent. The pinned ISO
  dataset checks country and subdivision codes, not cities or postcodes.
- [RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html#section-3)
  describes registration references and [RFC 9877](https://www.rfc-editor.org/rfc/rfc9877.html)
  defines RDAP geofeed links. This operator check is stricter than
  [consumer discovery](https://www.rfc-editor.org/rfc/rfc9632.html#section-4):
  a consumer can find a feed on a broader registration even when the
  closest one has no link. The check requires a direct reference.
- The checker is limited to 1,024 listed prefixes. It does not enumerate
  unlisted children, authenticate a signed feed, prove ownership or lease
  rights, check BGP or ROAs, or measure adoption by geolocation providers.

## For AI Agents

Read [AGENTS.md](AGENTS.md), then the [current checkpoint](PLANS.md).
The [architecture guide](ARCHITECTURE.md) maps the implementation and tests.
