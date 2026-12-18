# Portable geofeed checkpoint

Read [AGENTS.md](AGENTS.md) for the working rules and
[ARCHITECTURE.md](ARCHITECTURE.md) for the code and test map.
Check the publishing repository and its default branch before resuming.
The evidence below is for AS149794, not a release or data requirement for a fork.

## Verified production: 18 December 2026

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

## Current work: IPv6 spelling and maintainer guidance

Base: `fd559edf69a0eb4d1f60c3de0b1e78baf0d1039a`. The previous validator
accepted `2001:DB8::1` but rejected `2001:DB8::1/128`. The candidate
rejects both spellings on publication. Canonical forms remain valid
individually and duplicate together. Comparison stays advisory. The
[operator guide](README.md#optional-local-tools) covers first setup and
refresh without changing the bootstrap safeguards.

Local checks: validation and comparison against the base passed. All
204 offline tests ran without skips, including failed repair without
writes and rejection before registry access. Ruff, formatting, strict
mypy, actionlint and the limited secret scan passed. The example rows
validated, internal links resolved and the CSV blob stayed identical.
These are local results, not evidence of a new deployment.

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

Protected review and final verification found no functional regression.
The one documentation recheck covered tree `a84be79ed351b98368a013db7f6313ee22f1b37f`.
Only this checkpoint and the README changed afterwards: clarify inherited
fork links and check Python and pip before moving an old environment.

Obtain an operator decision on the final documentation delta before
release. Do not repeat the general review. GitHub CI and post-merge
checks are pending. If already published, check the PR and the accepted
commit's two push workflows before acting. Record production evidence
on that PR and return to routine monitoring. Revert a material regression
through a protected PR.
