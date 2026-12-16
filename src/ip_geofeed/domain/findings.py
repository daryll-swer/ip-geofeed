"""Safe diagnostic vocabulary, separate from execution evidence."""

import re
from dataclasses import dataclass
from typing import Literal

from ip_geofeed.domain.execution import ReportStage

type ReportSeverity = Literal["info", "warning", "failure", "incomplete", "superseded"]
type ReportOutcome = Literal["pass", "warning", "failure", "incomplete", "superseded"]

SEVERITY: dict[ReportOutcome | ReportSeverity, int] = {
    "info": 0,
    "pass": 0,
    "warning": 1,
    "failure": 2,
    "incomplete": 3,
    "superseded": 4,
}
RPKI_EVIDENCE_MISSING = "rpki-evidence-missing"
RPKI_FINDING_CONTRADICTION = "rpki-finding-contradiction"
FINDING_LIMIT = "finding-limit"
SIZE_LIMIT = "report-size-limit"
EMPTY_BGP = "no-observed-origin-routes"
NO_MANAGED = "no-managed-publications"
OWNED_UNDISCOVERABLE = "owned-reference-undiscoverable"
CANDIDATE_DELEGATION_CONFLICT = "candidate-delegation-conflict"
CANDIDATE_SCOPE_LIMIT = "candidate-scope-limit"
CODE = re.compile(r"[a-z][a-z0-9-]{0,62}")

RPKI_INVALID_CODES = frozenset({"rpki-invalid-asn", "rpki-invalid-length"})
RPKI_FAILURE_CODES = RPKI_INVALID_CODES | {"rpki-not-found"}

# Reserved parser errors have the same source vocabulary in all three forms.
_CSV_ERRORS = frozenset(
    {
        "bare-cr",
        "control-character",
        "duplicate-prefix",
        "empty-feed",
        "inconsistent-subdivision",
        "input-size-limit",
        "invalid-country",
        "invalid-csv",
        "invalid-prefix",
        "invalid-subdivision",
        "invalid-utf8",
        "publication-requires-crlf",
        "record-size-limit",
        "row-count-limit",
        "unknown-country",
        "unknown-subdivision",
        "utf8-bom",
    }
)
INPUT_ADVISORIES = frozenset(
    {
        "comma-in-locality",
        "extra-fields-ignored",
        "legacy-blank-country",
        "noncanonical-ipv6",
        "omitted-fields",
    }
)
_CSV_CODES = (
    _CSV_ERRORS
    | {f"{source}-{code}" for source in ("fetched", "managed") for code in _CSV_ERRORS}
    | INPUT_ADVISORIES
    | {"lf-line-ending"}
)
_INPUT_CODES = frozenset(
    {
        "accepted-feed-unavailable",
        "accepted-policy-unavailable",
        CANDIDATE_DELEGATION_CONFLICT,
        "candidate-not-accepted-revision",
        CANDIDATE_SCOPE_LIMIT,
        "invalid-policy",
        "local-file-unavailable",
        "policy-entry-limit",
        "policy-nesting-limit",
        "policy-not-accepted-revision",
        "policy-unavailable",
    }
)
_AUTHORITY_CODES = frozenset(
    {
        "ambiguous-registry-boundaries",
        "ambiguous-registry-reference",
        "authority-plan-scope-mismatch",
        "contradictory-rdap-registrants",
        "delegated-reference-missing",
        "delegation-inherits-external-reference",
        "explicit-row-in-independent-delegation",
        "geofeed-signature-not-verified",
        "invalid-whois-query",
        "lease-does-not-cover-row",
        "lease-evidence-unavailable",
        "lease-invalid",
        "lease-no-irr",
        "lease-no-route",
        "lease-supported-by-apnic-irr",
        "leased-reference-missing",
        "malformed-rdap-autnum",
        "malformed-rdap-network",
        "malformed-whois-registration",
        "malformed-whois-response",
        "malformed-whois-route",
        "managed-and-delegated-reference-collision",
        "missing-as-registrant",
        "missing-network-registrant",
        "missing-reference-registrant",
        "missing-whois-coverage",
        OWNED_UNDISCOVERABLE,
        "plaintext-whois-url-binding",
        "rdap-geofeed-media-type-missing",
        "rdap-whois-range-conflict",
        "rdap-whois-reference-conflict",
        "rdap-whois-registrant-conflict",
        "registry-cell-coverage-mismatch",
        "registry-query-count-limit",
        "registry-selection-limit",
        "transport-initialisation-unavailable",
        "whois-attribute-limit",
        "whois-body-limit",
        "whois-child-range-conflict",
        "whois-line-limit",
        "whois-object-limit",
        "whois-service-error",
        "whois-unavailable",
    }
)
_OTHER_RESERVED_CODES = frozenset(
    {
        "authority-selection-mismatch",
        "delegated-feed-has-no-in-scope-data",
        EMPTY_BGP,
        "feed-http-status",
        FINDING_LIMIT,
        "main-reference-ipc-timeout",
        "main-reference-ipc-unavailable",
        "main-reference-unavailable",
        "main-revision-superseded",
        "malformed-bgp-observation",
        "malformed-main-reference",
        NO_MANAGED,
        "publication-byte-mismatch",
        "publication-final-check-unavailable",
        "publication-http-status",
        "receipt-evidence-unavailable",
        "redirect-cycle",
        RPKI_EVIDENCE_MISSING,
        RPKI_FINDING_CONTRADICTION,
        SIZE_LIMIT,
        "stale-bgp-observation",
        "unapproved-https-port",
        "unsafe-https-url",
    }
)

_NON_RPKI_INTERRUPTS = (
    _CSV_CODES | _INPUT_CODES | _AUTHORITY_CODES | _OTHER_RESERVED_CODES | RPKI_FAILURE_CODES
)


def rpki_interruption_code(code: str) -> bool:
    """Allow shared HTTP/API, RPKI and extension stops, not other reserved claims."""
    return CODE.fullmatch(code) is not None and code not in _NON_RPKI_INTERRUPTS


@dataclass(frozen=True, slots=True)
class Finding:
    """An immutable public finding with an optional canonical prefix."""

    stage: ReportStage
    severity: ReportSeverity
    code: str
    prefix: str | None = None

    def document(self) -> dict[str, str]:
        finding = {"stage": self.stage, "severity": self.severity, "code": self.code}
        if self.prefix is not None:
            finding["prefix"] = self.prefix
        return finding
