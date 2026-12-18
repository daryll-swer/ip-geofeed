# Portable geofeed checkpoint

## Local candidate: 2026-12-18

**Review complete. WHOIS policy accepted. Protected release pending.**
Start with the
[operator guide](README.md) and [architecture](ARCHITECTURE.md).

### Decision log

- A GitHub operator can supply a valid replacement CSV, enable Actions
  and configure registry references without local tools or code changes.
  GitHub.com identity and the default branch determine the expected raw
  URL. No hardcoded operator, ASN, branch or registration URL in code.
- Keep strict offline validation, optional formatting repair and advisory
  comparison. Treat the original geographic rows as fixture examples.
  No licence or dependency changes.
- Check only listed CIDRs against authoritative RDAP and WHOIS references.
  Use IANA bootstrap, literal URL equality and per-row diagnostics. No
  downloads from those references or traversal of unlisted children.
  See [ADR 0023](docs/adr/0023-network-safety.md).
- Retire ASN, routing, lease checks, publication polling, policy file,
  report handoff and issue writes together. Read-only Actions replace
  automatic issue reconciliation. See [ADR 0024](docs/adr/0024-issue-recovery.md).

### Registration behaviour

Choose the closest network covering the whole listed prefix before
examining URLs. A broader-only record may qualify. A closer registration
without a link never borrows one. No parent queries or inheritance.

All four previous findings were reproduced before editing. The new
[tests](tests/unit/test_registry.py) exercise the real registry decision
with offline responses. The production changes are confined to the
[network record parser](src/ip_geofeed/registry/_records.py).

| Input | Result after correction |
|---|---|
| RDAP link context names a /23 outside the returned /24 | Incomplete. A query inside the returned range still works. |
| WHOIS contains a closer record and a service error | Incomplete in either order. An outage without network records can still use RDAP. |
| A direct WHOIS Geofeed marker is split across lines | Incomplete. Ordinary remarks remain unrelated. |
| A WHOIS range partly overlaps the listed row alongside a whole-row record | Compare the covering record. A partial-only network reply is still incomplete. |

### Verification

- Read-only validation and comparison with the PR #49 commit passed.
  The CSV matches the accepted Git blob below. No changes to dependency
  pins. Both Git whitespace checks and relative documentation paths passed.
- `./geofeed check` passed 155 unit, 11 property and 32 acceptance tests
  without skips, Ruff lint and format, strict mypy, actionlint and the
  limited secret scan.
- An isolated runner verified read-only inputs and scratch-only writes,
  denied sibling reads, shared Git access and outbound sockets. All four
  cases and seven controls passed. Fourteen earlier scenarios made no
  parent requests. The IPv4/IPv6 matrix returned the expected 216 matches,
  216 mismatches, 168 missing and 48 conflicts. These are synthetic results.

### Protected review and decision

The single authorised protected text review verified the four original
cases and reported two regressions in the proposed parser. The helper
passed the containment controls and returned the expected packet hash.
The reviewer received the production diff and 21 selected files, not the
checkout, and did not run code.

Both follow-up findings were reproduced on the reviewed version and
corrected locally. The [regressions](tests/unit/test_registry.py) cover:

- Opaque URNs containing `/ip/` and unrelated URI octets such as `%FF`
  must not invalidate an otherwise correct link. Check only IP lookup
  contexts and decode just the address operand.
- WHOIS errors with non-breaking spaces must be recognised, without
  joining lines. Test both orders and the error-only control.

The reviewer-designed cases passed in the isolated runner after correction.
The full local checks above apply to the corrected candidate. The
protected text recheck cleared RDAP and confirmed WHOIS handling for
spaces, tabs, non-breaking spaces, LF, CRLF and error-only replies.

The operator accepted the remaining boundary case: the
[parser](src/ip_geofeed/registry/_records.py) recognises LF and CRLF
as WHOIS line endings. U+2028 counts as whitespace within a line.
Consequently, `%\u2028ERROR` alongside network records gives incomplete,
even if another record would establish a mismatch. Neither outcome
passes. This decision does not change the CSV line-ending policy.

SHA-256 identifiers (worktree manifests cover sorted paths, modes and
file hashes, excluding this changing checkpoint):

- Reviewed manifest: `93d6fdbcc642822b1675dcf0e60532f670e1c267dc952a489409d64b4adf6835`
- Protected packet: `fcff24077ade57cc5f691a84ed965d4bd1d1c718552acd12fb56432cd640a520`
- Corrected manifest: `ef9e4d599780b7216a07aa552e5d8344cd5e28dba99751b927224220de1cc6c1`
- Targeted recheck packet: `251d12cd9f02675429df982440c3e92111fad750ed8a20c1d86bfacaca9d83f5`

### Next safe action

Verify the protected PR runs the required `validate` job on the reviewed
tree. Merge only when the base, head, tests and protections agree. After
merge, verify both push workflows on the accepted revision, inspect the
registration summary and compare the public CSV with Git. Confirm the
branch protections and historical issue are unchanged. Record the results
here. Revert through a protected PR if necessary; restoring old workflow
write permissions requires separate review.

## Last verified production: 2026-12-16

[PR #49](https://github.com/daryll-swer/ip-geofeed/pull/49) was squash-merged
as [fcde62a48f110f8dd7fd8cf8037012cd2e0a272a](https://github.com/daryll-swer/ip-geofeed/commit/fcde62a48f110f8dd7fd8cf8037012cd2e0a272a).
The accepted tree matched the reviewed and tested tree
`a81fcc002b234193b1ab813ed10f7f9e13dac13f`. Branch protections and the
required `validate` check were unchanged.

[Validation](https://github.com/daryll-swer/ip-geofeed/actions/runs/49838126520)
passed 293 tests. The [old live workflow](https://github.com/daryll-swer/ip-geofeed/actions/runs/49838133895)
passed all four jobs on attempt one. The audit and publication reports
covered 9/9 APNIC prefixes and one managed feed; the audit recorded 7/7
observed origins RPKI valid. The writer left [issue #14](https://github.com/daryll-swer/ip-geofeed/issues/14)
closed. These are historical observations, not new requirements.

The operator redirect and direct GitHub download matched the accepted
blob: 425 bytes, 11 CRLF lines, nine rows, SHA-256
`2b3a14644b09722d2d2674f3319cc5dd889bb633e86227c47ae63a55b446ab16`.
This did not establish the literal reference text for every registration.
