# Portable geofeed checkpoint

Start with the [operator guide](README.md) and [architecture](ARCHITECTURE.md).
For releases after this checkpoint, check the merged PR and the
[workflow runs](https://github.com/daryll-swer/ip-geofeed/actions) for
the accepted commit. A checkpoint does not authorise publication.

## Verified production: 18 December 2026

[PR #51 production evidence](https://github.com/daryll-swer/ip-geofeed/pull/51#issuecomment-7830303256):
the reviewed candidate, [PR test merge](https://github.com/daryll-swer/ip-geofeed/actions/runs/50225208560)
and accepted [0eb967b](https://github.com/daryll-swer/ip-geofeed/commit/0eb967bd5ad6e051684c0c331d35794aabd86c99)
on `main` had the same tree, `85dcf6336389903f923d497febac4fb3bea412f1`.

- [Production validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/50225575769)
  passed all 199 tests without skips and completed the quality gates.
- [Registration monitoring](https://github.com/daryll-swer/ip-geofeed/actions/runs/50225575714)
  matched every listed prefix exactly once: nine matches across four
  APNIC WHOIS registrations, no failed or incomplete rows. Both push
  workflows passed on attempt one. These are observations, not quotas.
  Other RIR formats were tested offline, not against live registrations.
- The operator URL returned HTTP 301 to the expected raw GitHub CSV.
  Both downloads matched the accepted blob: 425 bytes, 11 CRLF lines,
  nine prefixes, SHA-256 `2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`.
- Branch protection and the required check were unchanged.
  [Issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14)
  remained closed with its previous update timestamp.

## Registration decisions

Check each listed prefix against the closest registration covering it
in full. Compare the literal raw CSV URL for the publishing repository
and default branch. Do not query parents, inherit references or fetch
the registered URL. See [ADR 0023](docs/adr/0023-network-safety.md) and
the [offline cases](tests/unit/test_registry.py).

The WHOIS [parser](src/ip_geofeed/registry/_records.py) recognises LF and CRLF
as WHOIS line endings. U+2028 counts as whitespace within a line.
Consequently, `%\u2028ERROR` alongside network records gives incomplete,
even if another record would establish a mismatch. Neither outcome
passes. This decision does not change the CSV line-ending policy.

## HTTP retry timing

Redirects no longer renew the [attempt deadline](ARCHITECTURE.md#network-timing).
Only a direct caller with an unusually long budget could use renewal.
The [retry tests](tests/unit/test_http_retry.py) cover refusal without
replay, retained cooldowns, early and late wake-ups and a wait that fits.
An unresolved transfer must stay incomplete, never a WHOIS match or
mismatch from the previous registry.

Offline comparisons with `0eb967b` matched for ten `check-registrations`
and seven `check-runtime` cases, including request order, destinations,
timing, deadlines, diagnostics and exits. No live faults were injected.
Isolated simulations of time lost before and after sleep stopped at
expiry without replaying the source. Ten destination DNS timeout
scenarios also matched the baseline: a lookup that starts in time may
fail and trigger a normal retry within the caller's deadline. Local
validation and comparison passed. The CSV blob is unchanged.
`./geofeed check` passed all 203 tests without skips and all quality gates.

The [accepted timing limitation](docs/adr/0023-network-safety.md#accepted-timing-limitation)
also exists on `0eb967b`. In an isolated 600-second simulation the
redirected hop passed its entry check at second 119, resumed at expiry
at 120 and retried the source at 121. At the shipped 45-second RDAP
limit both versions stopped without starting DNS or retrying.

## Next safe action

Find the PR for `maintenance/http-retry-timing` and check its Actions runs:

- If the candidate is still local, verify the diff and protected review
  against the current tree. With release authority, commit, push and open
  one PR against the accepted default branch. GitHub CI is still pending
  at this stage. If already pushed, check the remote head before retrying.
- If open, confirm protected review, required `validate` and agreement
  between the reviewed and GitHub-tested trees before an authorised merge.
- If merged, check the PR for verification of both push workflows, actual
  row results, CSV bytes and protections. Record any missing evidence on
  that PR. Once verified, resume routine monitoring.

For a material regression, use a protected revert PR.
