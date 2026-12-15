"""Receiver-owned provenance for recognised v4 diagnostic codes."""

from ip_geofeed.domain.execution import ReportStage, Work
from ip_geofeed.domain.findings import Finding

# Input publishes parser codes verbatim. Audit prefixes errors, not advisories;
# publication only parses divergent bodies and turns resource limits into warnings.
CSV_FATAL = frozenset(
    {
        "bare-cr",
        "control-character",
        "duplicate-prefix",
        "empty-feed",
        "inconsistent-subdivision",
        "invalid-country",
        "invalid-csv",
        "invalid-prefix",
        "invalid-subdivision",
        "invalid-utf8",
        "publication-requires-crlf",
        "unknown-country",
        "unknown-subdivision",
        "utf8-bom",
    }
)
CSV_LIMITS = frozenset({"input-size-limit", "record-size-limit", "row-count-limit"})
LF_WARNING = "lf-line-ending"
FETCHED_CRLF = "fetched-publication-requires-crlf"
PARSE_WARNINGS = frozenset(
    {
        "comma-in-locality",
        "extra-fields-ignored",
        "legacy-blank-country",
        LF_WARNING,
        "noncanonical-ipv6",
        "omitted-fields",
    }
)
MANAGED_PARSE_LIMITS = frozenset(f"managed-{code}" for code in CSV_LIMITS)
_FETCHED_LIMITS = frozenset(f"fetched-{code}" for code in CSV_LIMITS)
_FETCHED_FATAL = frozenset(f"fetched-{code}" for code in CSV_FATAL)
_MANAGED_FATAL = frozenset(f"managed-{code}" for code in CSV_FATAL)

SWEEP_GUARDS = frozenset(
    {"main-reference-ipc-timeout", "main-reference-ipc-unavailable", "main-reference-unavailable"}
)
_HTTP_STAGES: frozenset[ReportStage] = frozenset(
    {"authority", "bgp", "currency", "feeds", "publication", "rpki"}
)
_FIXED_API_STAGES = _HTTP_STAGES - {"feeds", "publication"}
_HTTP_INTERRUPTS = frozenset(
    {
        "ambiguous-http-header",
        "chunk-framing-limit",
        "connect-unavailable",
        "decoded-body-limit",
        "dns-invalid-answer",
        "dns-no-usable-answer",
        "dns-resolver-busy",
        "dns-timeout",
        "dns-unsupported-family",
        "dns-worker-unavailable",
        "http-header-limit",
        "http-interim-response-limit",
        "http-line-limit",
        "http-retry-after-budget-exceeded",
        "http-transient-status",
        "invalid-gzip",
        "invalid-http-chunk",
        "invalid-http-framing",
        "invalid-http-header",
        "invalid-http-line",
        "invalid-http-status",
        "invalid-interim-http-framing",
        "network-io-unavailable",
        "non-public-address",
        "redirect-not-allowed",
        "surplus-http-body",
        "tls-protocol-error",
        "tls-verification-failed",
        "transferred-body-limit",
        "truncated-gzip",
        "truncated-response",
        "unexpected-not-modified",
        "unsupported-content-encoding",
        "unsupported-http-upgrade",
    }
)
_REFERENCE_URL_ERRORS = frozenset({"unapproved-https-port", "unsafe-https-url"})
_API_INTERRUPTS = frozenset({"api-http-status", "malformed-api-response"})
_RIPE_INTERRUPTS = frozenset({"malformed-ripestat-envelope", "malformed-rpki-evidence"})
RPKI_OPAQUE_INTERRUPTS = _HTTP_INTERRUPTS | _API_INTERRUPTS | _RIPE_INTERRUPTS
_AUTHORITY_START = frozenset(
    {
        "authority-plan-scope-mismatch",
        "malformed-rdap-autnum",
        "missing-as-registrant",
        "registry-query-count-limit",
        "transport-initialisation-unavailable",
    }
)
_REGISTRATION_INTERRUPTS = frozenset(
    {
        "ambiguous-registry-boundaries",
        "ambiguous-registry-reference",
        "invalid-whois-query",
        "lease-evidence-unavailable",
        "malformed-rdap-network",
        "malformed-whois-registration",
        "malformed-whois-response",
        "malformed-whois-route",
        "missing-network-registrant",
        "missing-reference-registrant",
        "missing-whois-coverage",
        "rdap-whois-range-conflict",
        "rdap-whois-reference-conflict",
        "rdap-whois-registrant-conflict",
        "registry-cell-coverage-mismatch",
        "registry-selection-limit",
        "whois-attribute-limit",
        "whois-body-limit",
        "whois-child-range-conflict",
        "whois-line-limit",
        "whois-object-limit",
        "whois-service-error",
        "whois-unavailable",
    }
)
_INTERRUPTION_STAGES: dict[str, frozenset[ReportStage]] = {
    **dict.fromkeys(_HTTP_INTERRUPTS, _HTTP_STAGES),
    **dict.fromkeys(_API_INTERRUPTS, _FIXED_API_STAGES),
    **dict.fromkeys(_REGISTRATION_INTERRUPTS | _AUTHORITY_START, frozenset({"authority"})),
    **dict.fromkeys(_REFERENCE_URL_ERRORS, frozenset({"authority", "feeds", "publication"})),
    **dict.fromkeys(SWEEP_GUARDS, frozenset({"currency", "publication"})),
    "authority-selection-mismatch": frozenset({"feeds", "publication"}),
    "contradictory-rdap-registrants": frozenset({"authority"}),
    "malformed-bgp-observation": frozenset({"bgp"}),
    "malformed-main-reference": frozenset({"currency"}),
    "malformed-ripestat-envelope": frozenset({"bgp", "rpki"}),
    "malformed-rpki-evidence": frozenset({"rpki"}),
    "publication-final-check-unavailable": frozenset({"publication"}),
    "redirect-cycle": frozenset({"feeds", "publication"}),
    "stale-bgp-observation": frozenset({"bgp"}),
}
_PREFIXLESS_INTERRUPTS = (
    _AUTHORITY_START
    | SWEEP_GUARDS
    | {
        "authority-selection-mismatch",
        "publication-final-check-unavailable",
    }
)
REGISTRATION_NOTES = frozenset({"lease-supported-by-apnic-irr", "plaintext-whois-url-binding"})


def recognised_finding_fits(finding: Finding) -> bool:
    """Check intrinsic provenance, leaving unknown extension codes to v4 rules."""
    stage, severity, code = finding.stage, finding.severity, finding.code
    labelled = finding.prefix is not None
    if code in _FETCHED_FATAL | _FETCHED_LIMITS:
        return stage == "feeds" and severity == (
            "failure" if code in _FETCHED_FATAL else "incomplete"
        )
    if code in _MANAGED_FATAL | MANAGED_PARSE_LIMITS:
        return stage == "publication" and severity == (
            "failure" if code in _MANAGED_FATAL else "warning"
        )
    if code in PARSE_WARNINGS:
        return severity == "warning" and (
            stage == "feeds" or (stage == "input" and not labelled and code != LF_WARNING)
        )
    if code == "deadline-exceeded":
        return (stage == "publication" and severity == "warning") or (
            severity == "incomplete" and (not labelled or stage not in {"input", "bgp", "currency"})
        )
    if code == "geofeed-signature-not-verified":
        return stage == "authority" and severity == "info" and not labelled
    if stages := _INTERRUPTION_STAGES.get(code):
        return (
            stage in stages
            and severity == "incomplete"
            and (
                not labelled
                or (stage not in {"bgp", "currency"} and code not in _PREFIXLESS_INTERRUPTS)
            )
        )
    return True


def recognised_finding_progress(finding: Finding, work: Work) -> bool:
    """Reject claims that require work the report says could not have happened."""
    code, stage = finding.code, finding.stage
    if code == "authority-selection-mismatch" or code in _AUTHORITY_START:
        return work.attempted == 0
    if stage == "publication" and code in SWEEP_GUARDS:
        return bool(work.expected) and work.attempted == 0
    if stage == "currency" and code in SWEEP_GUARDS:
        return work.attempted > work.evaluated
    if code == "publication-final-check-unavailable":
        return work.expected is not None and work.evaluated < work.expected
    if stage == "authority" and code in REGISTRATION_NOTES:
        return work.attempted > 0
    if stage == "authority" and registration_interruption(finding):
        return work.attempted > work.evaluated
    if stage in {"bgp", "currency"} and code in (
        _HTTP_INTERRUPTS
        | _API_INTERRUPTS
        | _RIPE_INTERRUPTS
        | {"malformed-bgp-observation", "stale-bgp-observation", "malformed-main-reference"}
    ):
        return work.attempted > work.evaluated
    if stage == "input" and code in PARSE_WARNINGS:
        return work.evaluated == 1
    return True


def registration_interruption(finding: Finding) -> bool:
    """Separate IP registration attempts from the prefixless ASN lookup."""
    code = finding.code
    return code in _REGISTRATION_INTERRUPTS | _REFERENCE_URL_ERRORS or (
        finding.prefix is not None
        and code
        in (
            _HTTP_INTERRUPTS
            | _API_INTERRUPTS
            | {"contradictory-rdap-registrants", "deadline-exceeded"}
        )
    )


def lookup_interruption(finding: Finding) -> bool:
    """An exact recognised stop, not a generic extension or retention marker."""
    return finding.severity == "incomplete" and (
        finding.code == "deadline-exceeded" or finding.code in _INTERRUPTION_STAGES
    )


def named_stop_conflicts(findings: frozenset[Finding]) -> frozenset[str]:
    """A named attempt can yield only one recognised interruption, not one of each kind."""
    seen: set[str] = set()
    disputed: set[str] = set()
    for finding in findings:
        if finding.prefix is not None and lookup_interruption(finding):
            if finding.prefix in seen:
                disputed.add(finding.prefix)
            seen.add(finding.prefix)
    return frozenset(disputed)
