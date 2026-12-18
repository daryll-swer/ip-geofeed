# Portable geofeed checkpoint

Start with the [operator guide](README.md) and [architecture](ARCHITECTURE.md).
For releases after this checkpoint, check the merged PR and the
[workflow runs](https://github.com/daryll-swer/ip-geofeed/actions) for
the accepted commit. A checkpoint does not authorise publication.

## Verified production: 18 December 2026

[PR #50](https://github.com/daryll-swer/ip-geofeed/pull/50) merged into
`main` at 04:06 UTC as [c7a8a6d](https://github.com/daryll-swer/ip-geofeed/commit/c7a8a6d57f0a8f4075d1e0c477c6ee73b6b95a1b).
The reviewed candidate plus its release checkpoint, pushed commit
`2746251`, [PR test merge](https://github.com/daryll-swer/ip-geofeed/actions/runs/50221805302)
and accepted commit all had tree `ad7c9328d24ed1cbc822d9c7cb3a382a825c722c`.
The required `validate` job ran on the PR and passed.

- [Production validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/50222100250)
  passed all 198 tests without skips and completed the quality gates.
- [Registration monitoring](https://github.com/daryll-swer/ip-geofeed/actions/runs/50222100332)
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

## Input error maintenance

The parser documentation now describes line endings. Input errors retain
their code and optional line number; commands already determined the
exit status without reading a severity field. The main regression risk
was losing specific diagnostics or treating an incomplete registration
check as a mismatch.

Nine offline CLI cases matched the PR #50 baseline in exit status,
stdout, stderr and resulting CSV bytes. These included local repair,
read-only rejection, unavailable history and an oversized record:
validation returned 1 and registration checking returned 2. Local
`./geofeed check` passed 199 tests without skips and all quality gates.

## Next safe action

Find the PR for `maintenance/input-errors` and check its Actions runs:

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
