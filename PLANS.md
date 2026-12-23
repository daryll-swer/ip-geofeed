# Portable geofeed checkpoint

Read [AGENTS.md](AGENTS.md) for the working rules and
[ARCHITECTURE.md](ARCHITECTURE.md) for the code and test map.
Check the publishing repository and its default branch before resuming.
The evidence below is for AS149794, not a release or data requirement for a fork.

## Previous production checkpoint: 18 December 2026

[PR #52 production evidence](https://github.com/daryll-swer/ip-geofeed/pull/52#issuecomment-7832174410):
the PR tip, [GitHub test merge](https://github.com/daryll-swer/ip-geofeed/actions/runs/50238393887)
and accepted [fd559ed](https://github.com/daryll-swer/ip-geofeed/commit/fd559edf69a0eb4d1f60c3de0b1e78baf0d1039a)
on `main` shared tree `c7f08691752ad3a9cf1d6ed163bf96eac33f1182`.
Only the ADR 0023 clarification followed protected review; code and tests
were unchanged.

- [Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/50238795827)
  passed on attempt one. All 203 tests ran without skips (159 unit,
  11 property, 33 acceptance). CSV checks and quality gates passed.
- [Registration monitoring](https://github.com/daryll-swer/ip-geofeed/actions/runs/50238795889)
  passed on attempt one. All nine rows (four IPv4, five IPv6) matched
  exactly once across four APNIC WHOIS registrations. Other RIRs had
  offline coverage only. These counts describe that run, not future feeds.
- The operator link returned HTTP 301 to the raw CSV. Both downloads
  matched Git: 425 bytes, 11 CRLF lines, nine prefixes, SHA-256
  `2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`.
- Branch protection, including strict required `validate`, was unchanged.
  The historical issue remained closed. Monitoring uses Actions only.

## Current work: Bengaluru IPv4 location

Base: [PR #53](https://github.com/daryll-swer/ip-geofeed/pull/53#issuecomment-7832941883),
accepted on `main` as `995a965e3fce21530b921b005aeeb3cce4534c1c`.
Change only `122.99.127.0/24` from Singapore to Bengaluru, Karnataka,
India (`IN,IN-KA,Bengaluru,560001`). Keep `122.99.126.0/23` blank and
`2400:7060:1::/48` in Singapore. The README example follows the CSV.

Local verification: validation passed and comparison reported one location
change, with no prefixes added or removed. A byte comparison confirmed
the exact row replacement and no other CSV changes (nine prefixes,
425 bytes, 11 CRLF lines). All 204 offline tests passed without skips,
as did Ruff, formatting, strict mypy, actionlint and the limited secret scan.

## Boundaries to retain

- Compare the exact raw URL only at the closest registration covering
  the whole row. No parent lookups, inherited references or requests
  to registered URLs. WHOIS recognises LF and CRLF; U+2028 is whitespace
  within a line. A service error mixed with records remains incomplete.
- Redirects share an attempt deadline. The
  [accepted timing limitation](docs/adr/0023-network-safety.md#accepted-timing-limitation)
  concerns long direct callers, not the shipped RDAP budget of at most
  45 seconds. Revisit before increasing that budget or adding callers.

## Next safe action

Use the [release checks](AGENTS.md#verify-and-hand-off) for this change.
After merge, check both push workflows for the accepted commit and compare
the public CSV bytes with Git. See the [pull request for this branch](https://github.com/daryll-swer/ip-geofeed/pulls?q=is%3Apr+head%3Adata%2Fbengaluru-122-99-127)
for the outcome before taking further action.
