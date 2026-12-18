# Execution and trust boundaries

The publication is the root [CSV](geofeed.csv) on the default branch.
There is no build, upload or publishing client. [geofeed](geofeed) enters
the [strict CLI](src/ip_geofeed/cli.py) using the pinned interpreter.
The code is shared across public GitHub forks; an operator changes data,
not Python or YAML.

## Data path

- [feed/files.py](src/ip_geofeed/feed/files.py) reads bounded regular files
  without following symlinks. Formatting repair snapshots a single-link
  source, verifies identity and contents before replacement, and preserves
  ordinary permissions. Repair requires a single writer: the final check
  and atomic replacement are separate operations. Use `validate --check`
  when an editor or automation may be writing the same file.
- [feed/records.py](src/ip_geofeed/feed/records.py) decodes UTF-8, comments
  and CSV fields. The [network parser](src/ip_geofeed/domain/networks.py)
  gives a single address and its host CIDR the same key for duplicate
  detection and comparison. Check IPv6 spelling against the corresponding
  address or network text: both `2001:db8::1` and `2001:db8::1/128` are
  valid individually. Noncanonical spelling produces a warning, not an edit.
- [feed/parser.py](src/ip_geofeed/feed/parser.py)
  checks ISO membership via pinned pycountry. City and postal fields are
  text, not coordinates. Limits include 20 MiB of input, 128 Ki characters
  per record and 1,024 candidate prefixes. The separate limited secret scan
  rejects checkout files over 8 MiB.
- [feed/comparison.py](src/ip_geofeed/feed/comparison.py) owns publication
  policy. Both validation modes and registration preflight reject warnings.
  Local repair handles a leading BOM, LF or mixed line endings and an absent
  final CRLF. It validates the entire result before writing. Explicit paths,
  `--check`, CI and a different working directory disable repair.
  `compare` reports candidate warnings without promoting them to errors.
  It reads a historical path or bounded Git blob at a full commit ID and
  accepts historical LF and noncanonical spelling. A byte-only difference
  is distinct from a location change.

[InputError](src/ip_geofeed/domain/common.py) carries a safe code and
an optional line number. The command decides what the error means.
A candidate input error stops the command (exit 1 for `validate` or
`compare`). An unreadable historical baseline only warns. With unusable input,
`check-registrations` stops before network access (exit 2); it cannot
establish a registration mismatch. See [ADR 0024](docs/adr/0024-issue-recovery.md)
for the outcomes of actual lookups.

## Registration path

[identity.py](src/ip_geofeed/identity.py) derives the exact raw URL from
GitHub's repository and default branch on a trusted event. Locally it
reads a single GitHub `origin` and the symbolic `origin/HEAD`. Missing
identity stops the check. Changing those values changes expected text,
not the destinations the checker contacts.

[registrations.py](src/ip_geofeed/registrations.py) validates the file,
then asks one [Registry](src/ip_geofeed/registry/__init__.py) about each
distinct row. The run has 900 seconds; each prefix receives at most 90
seconds within that shared budget. Unfinished rows remain incomplete.
The result is a human-readable table, not an authorisation token.

1. [Bootstrap](src/ip_geofeed/registry/_bootstrap.py) uses the IANA
   service table for each address family. Match the longest covering
   prefix. Reject split or unknown services. The final approved RDAP
   service after a transfer determines the WHOIS host. Each redirecting
   endpoint must name the same destination across attempts for a query.
   A failed transfer must not fall back to the previous registry.
2. The [record parser](src/ip_geofeed/registry/_records.py) keeps only
   networks covering the whole CSV row. Ignore contacts, route objects,
   disjoint siblings, narrower children and partial overlaps. A WHOIS
   reply with networks but no covering range is incomplete, as is a
   reply mixing networks with a service error. A malformed link is
   distinct from a missing link.
3. [Registry](src/ip_geofeed/registry/__init__.py) queries the original
   prefix only. Select the smallest covering range across both replies,
   including irregular ranges. Crossing ranges or conflicting identities
   for the selected ARIN network cannot establish a match. There are no
   parent queries, supernet calculations or inherited references.
4. Compare only links at the selected range, without normalisation. Either
   protocol can supply a link; conflicting references fail. With no link,
   distinguish missing (both lookups returned covering records) from
   incomplete (unavailable evidence). A malformed direct link cannot
   be rescued by the other source. Never contact or print observed URLs.

## Network timing

The caller owns the overall deadline. IANA bootstrap uses the remaining
prefix budget. RDAP gets half the time left after bootstrap, and WHOIS
gets half the time left when it starts. Only RDAP follows redirects.
[Python maintenance](src/ip_geofeed/operations/maintenance.py) has a
separate 60-second deadline for its fixed release endpoint.

The [transport](src/ip_geofeed/networking/transport.py) has no CSV,
reporter or GitHub API dependency. One retry loop bounds both HTTPS and
WHOIS. Each attempt ends at the earlier of the caller's deadline and
120 seconds from its start. Redirects share that deadline; backoff
between attempts uses the caller's time. See [ADR 0023](docs/adr/0023-network-safety.md)
for network controls and [ADR 0024](docs/adr/0024-issue-recovery.md)
for notification semantics.

## Diagnose and test

| Symptom | First check | Offline regression |
|---|---|---|
| Bootstrap refuses an existing path | [Inspect the environment before refreshing](README.md#optional-local-tools) | [Bootstrap](tests/unit/test_bootstrap.py) |
| Format or ISO rejection | Reported line, code and committed bytes | [CLI](tests/acceptance/test_cli.py), [parser](tests/unit/test_feed.py), [file safety](tests/unit/test_input_limits.py) |
| Duplicate or noncanonical IPv6 | Address spelling versus network identity | [Prefix properties](tests/properties/test_feed_properties.py), [CLI](tests/acceptance/test_cli.py), [registration preflight](tests/acceptance/test_registrations.py) |
| A fork expects the upstream URL | Default branch, event or local origin | [Identity](tests/unit/test_identity.py) |
| Missing or conflicting reference | Whole CIDR, record scope and protocol | [Registry](tests/unit/test_registry.py), [properties](tests/properties/test_registry.py) |
| Timeouts or rejected referrals | Host, public addresses and remaining budget | [Transport](tests/unit/test_transport.py), [retries](tests/unit/test_http_retry.py) |
| Unexpected Actions result | Trigger, branch, command exit and summary | [Registrations](tests/acceptance/test_registrations.py), [workflows](tests/acceptance/test_workflows.py) |

Use `./geofeed test unit properties acceptance` for the offline suites;
`./geofeed check` also runs lint, formatting, strict typing, workflow lint
and the limited secret scan. The offline worker blocks Python socket events;
it is not an OS sandbox for hostile code.
