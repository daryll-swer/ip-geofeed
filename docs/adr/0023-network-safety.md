# ADR 0023: Keep a narrow, bounded network client

Decision for the balanced migration. Retain the existing validated socket
and HTTP code. A generic redirect-following client would need additional
controls for per-hop DNS pinning, credential isolation and total deadlines.

- Select APNIC registration with RDAP and WHOIS for each overlapping
  range. Prefer the most specific applicable reference. Missing RDAP
  links can permit WHOIS fallback; contradictory or malformed evidence
  must not. A third-party range needs authorisation within the lease.
  A registered route can support the existing IRR fallback only for
  uncontradicted NotFound, never Invalid or unavailable evidence.
- Never use registration location as a substitute for published data.
  [RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html) discovery is
  distinct from optional signed authentication. The repository does not
  authenticate its feed using a route-origin ROA.
- Validate HTTPS hosts and addresses on every hop. Reject non-public
  answers before connection; dial a validated numeric address with the
  original TLS hostname. Only EAFNOSUPPORT creating a socket permits
  trying a different family on the same vetted list and deadline.
  WHOIS is restricted to the APNIC service. No referral following.
- Bound DNS, requests, headers and bodies, follow at most five redirects,
  respect [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3)
  and stop if a valid delay cannot fit. No credential forwarding. Read
  complete fresh bodies for publication, not a stitched cache result.
- The 15-minute audit and two-hour publication budgets use monotonic
  time from execution, not commit age. Reserve the final ten minutes for
  rediscovery and preserve a separate 45-second confirmation budget.
  An incomplete refresh can retain an earlier mismatch as an observation
  but cannot establish persistent divergence.

For regressions use synthetic registry, DNS, TLS and HTTP fixtures, real
CSV parsing and a controllable clock. No live tests in the required job.
