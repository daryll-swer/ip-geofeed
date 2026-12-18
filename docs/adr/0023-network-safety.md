# ADR 0023: Bounded registration discovery

**Accepted for the portable checker.** Supersedes the APNIC-only lease,
routing and publication-fetch policy. The service to verify is the
registry, not the host named by a registry record.

## Trust and selection

- Use [IANA bootstrap](https://www.rfc-editor.org/rfc/rfc9224.html#section-5)
  and the [full CIDR lookup](https://www.rfc-editor.org/rfc/rfc9082.html#section-3.1.1).
  Determine the RIR from authoritative service metadata, never geography,
  origin ASN or operator name. Cache tables separately by address family.
- Read [RDAP network geofeed links](https://www.rfc-editor.org/rfc/rfc9877.html#section-2)
  and [WHOIS references](https://www.rfc-editor.org/rfc/rfc9632.html#section-3).
  A network's explicit `geofeed:` takes precedence over `remarks: Geofeed`
  on the same object. ARIN uses network ranges and comments. WHOIS is
  plaintext and neither protocol proves that the feed is signed or accurate.
- Select the closest network covering the whole listed CIDR **before**
  comparing links. Use the original prefix for both lookups. Never
  request all ancestors, round an irregular range or follow `parentHandle`,
  `Parent` or `inetnum-up`. These fields neither validate nor invalidate
  a direct link. One reply may still contain several networks.
- A broader registration can itself be the closest. Once a closer
  registration is found its missing link cannot be filled from above.
  This is an operator check, not [RFC 9632 feed consumption](https://www.rfc-editor.org/rfc/rfc9632.html#section-4).
  Parent traversal would answer a different question and require proving
  ancestry across incompatible registry formats.
- One unambiguous source at the selected range suffices. Reject crossing
  covering ranges, contradictory selected links and inconsistent ARIN
  network identity (different handles for the selected range or its
  handle reused on another covering range). Ignore links on broader
  ranges and records covering only part of the row. A WHOIS reply with
  networks but no covering range is incomplete. So is a reply mixing
  network records with a service error, regardless of their order.
  Without a link, require covering records from both protocols to report
  absence; otherwise report incomplete.
- Check the RDAP [link context](https://www.rfc-editor.org/rfc/rfc9083.html#section-4.2)
  separately from the feed target. For HTTP(S) or relative lookup paths,
  an explicit `/ip/` address or CIDR must fit within the returned network.
  It need not equal the network or request URL. Do not infer a range from
  an opaque identifier such as a URN.
  Treat a bare or split WHOIS `Geofeed` marker as malformed. These are
  local checks on the selected registration; never fetch the context.
- Compare the selected reference literally against the expected public
  GitHub raw URL. Do not normalise, dereference, log or display the
  observed value. This equality requirement is operator policy. There is
  no reason to resolve a registered host, let alone receive its content.

## Network controls

The [HTTPS client](../../src/ip_geofeed/networking/transport.py) accepts
port 443 only. IANA bootstrap uses a fixed endpoint. Limit RDAP requests
and redirects to the same IP query at the five vetted RIRs' HTTPS bases
listed by IANA for that address family. A trusted host alone is not
enough. Use the final service for WHOIS. An ordinary RDAP outage can
still leave the starting registry's WHOIS usable. After a redirect,
an exhausted retry, a changed delegation at any hop or a direct answer
from a delegating endpoint leaves the authority unconfirmed. Remember
each approved destination only for that lookup. Do not use stale WHOIS
data. Send validated single-line queries only to fixed RIR WHOIS hosts
on TCP 43. Never follow third-party WHOIS referrals.

Reject non-public DNS answers, dial a validated numeric address and
verify the original hostname and certificate over TLS. If socket creation
fails with `EAFNOSUPPORT`, try the next already validated address under
the same deadline. Do not repeat DNS to bypass a rejection.

The client bounds DNS, HTTP headers, framing, decompression and bodies.
Bootstrap is limited to 64 KiB, RDAP to 2 MiB, WHOIS to 4 MiB. There are
at most three attempts and five HTTPS redirects per attempt, always within
the caller's deadline. Respect valid
[Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3)
delays; stop if a required wait cannot fit. Malformed delays do not replace
local transient backoff. No authentication or write requests are needed.

A registry that omits links, requires an unsupported national referral
or publishes only an aggregate feed may be impossible to confirm.
Surface the limitation rather than accepting a third-party mirror.
