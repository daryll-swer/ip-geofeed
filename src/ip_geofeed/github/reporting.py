"""Render validated results without exposing URLs or remote diagnostic text."""

from ip_geofeed.domain.networks import public_ip
from ip_geofeed.results import Finding, Result

_CHECK_LABELS = {"authority": "Candidate rows", "feeds": "Selected feeds", "rpki": "Routes"}
_OUTCOMES = {
    "pass": "Passed",
    "warning": "Completed with warnings",
    "failure": "Failed",
    "incomplete": "Incomplete",
    "superseded": "Superseded",
}
_FINDINGS = {
    "authority-unavailable": "APNIC registration or authority could not be verified",
    "bgp-unavailable": "Route observations were unavailable",
    "candidate-not-accepted-revision": "The input geofeed differs from the accepted revision",
    "check-interrupted": "A check was interrupted",
    "comma-in-locality": "A locality contains a comma",
    "detail-limit": "The result exceeded its finding detail limit",
    "diagnosis-disputed": "The available evidence did not confirm a diagnosis",
    "extra-fields-ignored": "Extra feed fields were ignored",
    "feed-http-status": "A selected feed did not return HTTP 200",
    "feed-unavailable": "A selected feed could not be checked",
    "fetched-feed-invalid": "A selected feed contains invalid data",
    "input-unavailable": "The geofeed input was unavailable",
    "invalid-input": "The geofeed input is invalid",
    "lease-does-not-cover-row": "The lease does not cover the entire candidate prefix",
    "lease-invalid": "The observed route does not have valid lease authorisation",
    "lease-no-irr": "No corroborating APNIC IRR route supports the lease",
    "lease-no-route": "No observed route supports the lease",
    "lease-supported-by-apnic-irr": "The lease is supported by APNIC IRR evidence",
    "leased-reference-missing": "No geofeed reference was found for a leased prefix",
    "legacy-blank-country": "A location uses a legacy blank country field",
    "lf-line-ending": "The feed uses LF line endings",
    "no-managed-publications": "No publication was selected for comparison",
    "no-observed-origin-routes": "No origin routes were observed; RPKI was not evaluated",
    "noncanonical-ipv6": "The feed uses non-canonical IPv6 notation",
    "omitted-fields": "The feed omits optional fields",
    "owned-reference-undiscoverable": "No geofeed reference was found for an owned prefix",
    "plaintext-whois-url-binding": "The geofeed reference was sourced from plaintext WHOIS",
    "policy-not-accepted-revision": "The input policy differs from the accepted revision",
    "publication-byte-mismatch": "Published bytes differ from the accepted geofeed",
    "publication-currency-unavailable": "Main revision currency could not be verified",
    "publication-discovery-unavailable": "Publication targets could not be rediscovered",
    "publication-fetch-unavailable": "A publication could not be downloaded in full",
    "publication-final-check-unavailable": "The final publication check did not complete",
    "publication-http-status": "A publication did not return HTTP 200",
    "publication-mismatch-observed": "A publication mismatch was observed but not confirmed",
    "rdap-geofeed-media-type-missing": "An RDAP geofeed reference omits its media type",
    "registry-query-count-limit": "The registry query limit was reached",
    "registry-selection-limit": "The registry selection limit was reached",
    "rpki-invalid-asn": "RPKI: unauthorised origin ASN",
    "rpki-invalid-asn-and-length": "RPKI: unauthorised origin ASN and prefix length",
    "rpki-invalid-length": "RPKI: unauthorised prefix length",
    "rpki-not-found": "RPKI: no authorisation found",
    "rpki-unavailable": "RPKI evidence was unavailable",
}
_PREFIX_LIMIT = 3


def _finding_lines(findings: tuple[Finding, ...]) -> list[str]:
    # Keep every recognised finding code visible even when many prefixes share it.
    groups: dict[str, set[str]] = {}
    unknown = False
    for finding in findings:
        if finding.code not in _FINDINGS:
            unknown = True
            continue
        prefixes = groups.setdefault(finding.code, set())
        prefix = finding.prefix
        if prefix is not None and all(
            public_ip(str(endpoint))
            for endpoint in (prefix.network_address, prefix.broadcast_address)
        ):
            prefixes.add(str(prefix))
    lines = []
    for code, prefixes in sorted(groups.items()):
        examples = ", ".join(f"`{prefix}`" for prefix in sorted(prefixes)[:_PREFIX_LIMIT])
        more = len(prefixes) - _PREFIX_LIMIT
        suffix = f": {examples}" if examples else ""
        if more > 0:
            suffix += f" ({more} more)"
        lines.append(f"- {_FINDINGS[code]}{suffix}.")
    if unknown:
        lines.append("- Additional finding details were unavailable.")
    return lines


def render_issue_lines(result: Result | None, mode: str, status: str = "success") -> list[str]:
    """Show the job conclusion, check coverage and supported findings separately."""
    heading = {"audit": "Audit", "publication": "Publication"}.get(mode, "Geofeed check")
    lines = [f"### {heading}", ""]
    if status == "failure":
        lines.append("- The workflow job failed.")
    elif status != "success":
        lines.append("- A successful job conclusion was not available.")
    if result is None:
        return [*lines, "- No valid result for this workflow attempt."]
    label = _OUTCOMES.get(result.outcome, "Incomplete")
    lines.append(f"- Result: **{label}**.")
    for check in result.checks:
        if check.name not in _CHECK_LABELS:
            continue
        expected = "unknown" if check.expected is None else str(check.expected)
        lines.append(f"- {_CHECK_LABELS[check.name]}: {check.evaluated} of {expected} checked.")
    return [*lines, *_finding_lines(result.findings)]
