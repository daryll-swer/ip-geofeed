# ADR 0023: Keep a narrow, bounded network client

**Accepted.** Registry data can direct the checker to a third-party host.
Keep address validation, connection setup and redirect handling together
in [networking](../../src/ip_geofeed/networking/). A generic redirect-following
client would need additional controls for per-hop DNS pinning, credential
isolation and total deadlines.

## Registration and leases

- APNIC is the supported registry for this operator, not a geographic
  constraint or an RFC requirement. Other registries need separate
  review of discovery, identity and lease evidence. Do not infer the
  registry from where an address is used or from the route collector.
- Select APNIC registration with RDAP and WHOIS for each overlapping
  range. Prefer the most specific applicable reference. Missing RDAP
  links can permit WHOIS fallback; contradictory or malformed evidence
  must not. A third-party range needs authorisation within the lease.
  Compare the range's registrant with the APNIC ASN registrant.
- A lease needs a supporting prefix that covers the entire row and is
  contained by the lease. Check observed routes and covering validated
  ROA payloads at the supporting prefix length. A dormant lease need not
  have an observed announcement. APNIC IRR fallback requires a matching
  registered route and uncontradicted RPKI NotFound. IRR cannot override
  Invalid or an inconclusive RPKI lookup. See [authorisation](../../src/ip_geofeed/authority/authorisation.py).
- Never use registration location as a substitute for published data.
  [RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html) discovery is
  distinct from optional signed authentication. The repository does not
  authenticate its feed using a route-origin ROA.

## Transport and publication

- Accept only HTTPS with port 443, implicit or explicit. Reject other
  ports before connecting, including on redirects. An unsafe child URL
  is not a missing reference: do not substitute a parent. There is no
  port override in the transport. The policy retains `https_ports: []`
  and rejects non-empty settings. APNIC WHOIS uses TCP port 43.
- Validate HTTPS hosts and addresses on every hop. Reject non-public
  answers before connection; dial a validated numeric address with the
  original TLS hostname and certificate verification. If socket creation
  fails with `EAFNOSUPPORT`, try the next already vetted address under
  the original deadline. Do not turn other constructor errors into
  automatic fallback or resolve the hostname again to bypass validation.
  WHOIS is restricted to the APNIC service. No referral following.
- Bound DNS, requests, headers and bodies, follow at most five redirects,
  respect [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3)
  and stop if a valid delay cannot fit. No credential forwarding. Read
  complete fresh bodies for publication, not a stitched cache result.
- Public requests have at most three attempt budgets of up to 120 seconds
  each, bounded by the caller. Honour valid waits for the selected URL
  and responding hop across retries. If a wait exceeds 120 seconds or
  cannot fit, fail that request rather than shorten it. Missing or malformed
  delays leave local transient backoff in place and impose no redirect
  wait. Fixed endpoints do not follow redirects. GitHub throttling and
  mutation safety belong to the [writer](0024-issue-recovery.md).
- The 15-minute audit and two-hour publication budgets use monotonic
  time from execution, not commit age. Reserve the final ten minutes for
  rediscovery and preserve a separate 45-second confirmation budget.
  An incomplete refresh can retain an earlier mismatch as an observation
  but cannot establish persistent divergence. A successful first sweep
  still needs final confirmation. If convergence needs a second phase,
  discard old selections before refreshing, even when URLs look unchanged.

For regressions use synthetic registry, DNS, TLS and HTTP fixtures, real
CSV parsing and a controllable clock. No live tests in the required job.
See the [regression map](../../ARCHITECTURE.md#regression-map).
