# AS149794 IP Geofeed

Public IPv4 and IPv6 geolocation data for operators and geofeed consumers.

- [Operator URL](https://www.daryllswer.com/geofeed)
- [Published CSV](https://raw.githubusercontent.com/daryll-swer/ip-geofeed/main/geofeed.csv)

The CSV on `main` is the publication. No build, monitoring job or issue
update deploys it. The checker discovers references at APNIC at run time.

## Reading and changing the feed

The [RFC 8805](https://www.rfc-editor.org/rfc/rfc8805.html) fields are
prefix, country, subdivision, city and postal code. A more-specific prefix
can override an aggregate. Blank location fields mean no precise location
is asserted; they are not an anycast flag. Postal codes are deprecated
but retained where supplied. Review location accuracy and consent before
publishing precise data. Keep the file in UTF-8 with CRLF line endings.

Use Git and the final CPython release in [.python-version](.python-version)
as `python3`, with pip, on macOS arm64 or glibc Linux x86-64.
Bootstrap requires network access and a new, absent `.tooling/`.
The other commands below run offline.

```sh
./geofeed bootstrap
./geofeed validate
./geofeed compare --base-revision="$(git rev-parse HEAD)"
./geofeed check
```

Comparison is advisory. Use the actual proposed base SHA when comparing
committed changes. Submit a protected PR. The required `validate` job checks
the candidate without expecting APNIC, BGP or public caches to have
changed already.

## Monitoring

On a main push, manual main dispatch or Saturday at 12:00 IST, the
[live workflow](.github/workflows/live-audit.yml) runs two checks:

- **Audit:** APNIC authority, selected feed syntax and observed AS149794
  routes. A listed prefix need not be routed. A valid observation with
  no matching routes warns; no RPKI audit was possible.
- **Publication:** compare every managed body with the accepted bytes
  in one fresh round. Allow up to two hours for propagation. An initial
  mismatch alone does not establish persistent divergence.

[Issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14) tracks
warnings, failures and incomplete checks. Only the bot manages its body
and state. Use comments for operator notes. Two clean current jobs in the
same attempt can close it. A failed writer is a notification incident,
not evidence of incorrect geography. Check the Actions log separately.

**Weekly:** confirm a recent scheduled run, both results and the writer in
[Actions](https://github.com/daryll-swer/ip-geofeed/actions). A missing run
cannot notify you. Also check the separate Python maintenance summary.
Release drift does not change the runtime automatically.

The feed is unsigned. [RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html)
discovery, HTTPS and route-origin validation do not authenticate its
contents. WHOIS can be plaintext; RIS cannot observe every route.
See [architecture and troubleshooting](ARCHITECTURE.md).

## For AI Agents

Read [AGENTS.md](AGENTS.md), then [PLANS.md](PLANS.md).
