"""Independent finite v4 diagnostic and work vocabularies."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

from tests.reference.execution import Mode, Severity

type Subject = Literal["none", "public-or-redacted"]

STAGES: dict[Mode, tuple[str, ...]] = {
    "audit": ("input", "bgp", "rpki", "authority", "feeds"),
    "publication": ("input", "currency", "authority", "publication"),
}
SEVERITIES: tuple[Severity, ...] = ("info", "warning", "failure", "incomplete", "superseded")
EXIT = {"pass": 0, "warning": 0, "failure": 1, "incomplete": 2, "superseded": 3}
SEVERITY_RANK = {"info": 0, "pass": 0, "warning": 1, "failure": 2, "incomplete": 3, "superseded": 4}
DISPOSITIONS = {
    "UNATTEMPTED": 0,
    "INCOMPLETE": 1,
    "COMPLETE": 2,
    "FAILURE": 3,
    "WARNING": 4,
    "EXCLUDED": 5,
}
STATES = frozenset({"complete", "incomplete", "skipped", "superseded"})
WORK_REASONS = frozenset(
    {"work-unknown", "work-incomplete", "work-unfinished", "work-id-unknown", "work-scope-mismatch"}
)
EMPTY_SKIPS = frozenset({"no-observed-routes", "no-selected-urls", "no-managed-urls"})
SKIPS = EMPTY_SKIPS | {
    "invalid-input",
    "unreadable-input",
    "bgp-unavailable",
    "authority-blocked",
    "stale-revision",
}

CSV_FAILURES = frozenset(
    [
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
    ]
)
CSV_LIMITS = frozenset({"input-size-limit", "record-size-limit", "row-count-limit"})
CSV_ADVISORIES = frozenset(
    [
        "comma-in-locality",
        "extra-fields-ignored",
        "legacy-blank-country",
        "lf-line-ending",
        "noncanonical-ipv6",
        "omitted-fields",
    ]
)
ADMISSION_FAILURES = frozenset(
    {
        "candidate-delegation-conflict",
        "candidate-not-accepted-revision",
        "invalid-policy",
        "policy-not-accepted-revision",
    }
)
ADMISSION_INTERRUPTS = frozenset(
    {
        "accepted-feed-unavailable",
        "accepted-policy-unavailable",
        "candidate-scope-limit",
        "local-file-unavailable",
        "policy-entry-limit",
        "policy-nesting-limit",
        "policy-unavailable",
    }
)
ACCEPTED_INPUT_CODES = frozenset(
    {
        "accepted-feed-unavailable",
        "accepted-policy-unavailable",
        "candidate-not-accepted-revision",
        "policy-not-accepted-revision",
    }
)
HTTP_INTERRUPTS = frozenset(
    [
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
    ]
)
API_INTERRUPTS = frozenset({"api-http-status", "malformed-api-response"})
URL_INTERRUPTS = frozenset({"unsafe-https-url", "unapproved-https-port"})
RIPE_INTERRUPTS = frozenset({"malformed-ripestat-envelope", "malformed-rpki-evidence"})
SWEEP_INTERRUPTS = frozenset(
    {"main-reference-ipc-timeout", "main-reference-ipc-unavailable", "main-reference-unavailable"}
)
AUTHORITY_START = frozenset(
    {
        "authority-plan-scope-mismatch",
        "malformed-rdap-autnum",
        "missing-as-registrant",
        "registry-query-count-limit",
        "transport-initialisation-unavailable",
    }
)
REGISTRATION_INTERRUPTS = frozenset(
    [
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
    ]
)
REGISTRATION_NOTES = frozenset({"lease-supported-by-apnic-irr", "plaintext-whois-url-binding"})
AUTHORITY_FAILURES = frozenset(
    [
        "delegated-reference-missing",
        "delegation-inherits-external-reference",
        "explicit-row-in-independent-delegation",
        "lease-does-not-cover-row",
        "lease-invalid",
        "lease-no-irr",
        "lease-no-route",
        "leased-reference-missing",
    ]
)
RPKI_CODES: dict[str, tuple[str, ...]] = {
    "valid": (),
    "not-found": ("rpki-not-found",),
    "invalid-asn": ("rpki-invalid-asn",),
    "invalid-length": ("rpki-invalid-length",),
    "invalid-asn-and-length": ("rpki-invalid-asn", "rpki-invalid-length"),
}
ROUTE_FAILURES = frozenset(code for codes in RPKI_CODES.values() for code in codes)
RETENTION = frozenset({"finding-limit", "report-size-limit"})


@dataclass(frozen=True)
class Rule:
    """A possible diagnostic identity before corroborating its work."""

    stage: str
    severity: Severity
    subject: Subject
    mode: Mode | None = None


def _csv_rules() -> Iterator[tuple[frozenset[str], Rule]]:
    transforms: tuple[tuple[str, str, Severity], ...] = (
        ("feeds", "fetched-", "incomplete"),
        ("publication", "managed-", "warning"),
    )
    for stage, stem, severity in transforms:
        yield (
            frozenset(stem + code for code in CSV_FAILURES),
            Rule(stage, "failure", "public-or-redacted"),
        )
        yield (
            frozenset(stem + code for code in CSV_LIMITS),
            Rule(stage, severity, "public-or-redacted"),
        )
    input_rules: tuple[tuple[frozenset[str], Severity], ...] = (
        (CSV_FAILURES | ADMISSION_FAILURES, "failure"),
        (CSV_LIMITS | ADMISSION_INTERRUPTS, "incomplete"),
        (CSV_ADVISORIES - {"lf-line-ending"}, "warning"),
    )
    for codes, severity in input_rules:
        yield codes - ACCEPTED_INPUT_CODES, Rule("input", severity, "none")
        yield codes & ACCEPTED_INPUT_CODES, Rule("input", severity, "none", "publication")
    yield (
        CSV_ADVISORIES | {"delegated-feed-has-no-in-scope-data"},
        Rule("feeds", "warning", "public-or-redacted"),
    )


def _interruption_rules() -> Iterator[tuple[frozenset[str], Rule]]:
    for stage in ("bgp", "rpki", "authority", "feeds", "currency", "publication"):
        subject: Subject = "none" if stage in {"bgp", "currency"} else "public-or-redacted"
        yield HTTP_INTERRUPTS, Rule(stage, "incomplete", subject)
        if stage not in {"feeds", "publication"}:
            yield API_INTERRUPTS, Rule(stage, "incomplete", subject)
        if stage in {"authority", "feeds", "publication"}:
            yield URL_INTERRUPTS, Rule(stage, "incomplete", subject)
        if stage in {"feeds", "publication"}:
            yield frozenset({"redirect-cycle"}), Rule(stage, "incomplete", subject)
            yield frozenset({"authority-selection-mismatch"}), Rule(stage, "incomplete", "none")
        if stage in {"currency", "publication"}:
            yield SWEEP_INTERRUPTS, Rule(stage, "incomplete", "none")
    for stage in set(STAGES["audit"]) | set(STAGES["publication"]):
        yield RETENTION, Rule(stage, "incomplete", "none")
        yield (
            frozenset({"deadline-exceeded"}),
            Rule(
                stage,
                "incomplete",
                "none" if stage in {"input", "bgp", "currency"} else "public-or-redacted",
            ),
        )


def _operation_rules() -> Iterator[tuple[frozenset[str], Rule]]:
    operations: tuple[tuple[set[str] | frozenset[str], str, Severity, Subject], ...] = (
        (
            REGISTRATION_INTERRUPTS | {"contradictory-rdap-registrants"},
            "authority",
            "incomplete",
            "public-or-redacted",
        ),
        (AUTHORITY_START, "authority", "incomplete", "none"),
        (AUTHORITY_FAILURES, "authority", "failure", "public-or-redacted"),
        ({"managed-and-delegated-reference-collision"}, "authority", "failure", "none"),
        (
            {"owned-reference-undiscoverable", "rdap-geofeed-media-type-missing"},
            "authority",
            "warning",
            "public-or-redacted",
        ),
        (REGISTRATION_NOTES, "authority", "info", "public-or-redacted"),
        ({"geofeed-signature-not-verified"}, "authority", "info", "none"),
        (
            {"malformed-bgp-observation", "malformed-ripestat-envelope", "stale-bgp-observation"},
            "bgp",
            "incomplete",
            "none",
        ),
        ({"no-observed-origin-routes"}, "bgp", "warning", "none"),
        (RIPE_INTERRUPTS, "rpki", "incomplete", "public-or-redacted"),
        (ROUTE_FAILURES, "rpki", "failure", "public-or-redacted"),
        ({"rpki-evidence-missing", "rpki-finding-contradiction"}, "rpki", "incomplete", "none"),
        ({"feed-http-status"}, "feeds", "failure", "public-or-redacted"),
        (
            {"publication-http-status", "publication-byte-mismatch"},
            "publication",
            "failure",
            "public-or-redacted",
        ),
        ({"deadline-exceeded"}, "publication", "warning", "public-or-redacted"),
        ({"no-managed-publications"}, "publication", "warning", "none"),
        ({"publication-final-check-unavailable"}, "publication", "incomplete", "none"),
        ({"malformed-main-reference"}, "currency", "incomplete", "none"),
        ({"main-revision-superseded"}, "currency", "superseded", "none"),
        ({"receipt-evidence-unavailable"}, "authority", "incomplete", "none"),
        ({"receipt-evidence-unavailable"}, "bgp", "incomplete", "none"),
    )
    for codes, stage, severity, subject in operations:
        yield frozenset(codes), Rule(stage, severity, subject)


def rules() -> dict[str, frozenset[Rule]]:
    """Expand the reviewed families into a closed test inventory."""
    inventory: dict[str, set[Rule]] = {}
    for codes, rule in (*_csv_rules(), *_interruption_rules(), *_operation_rules()):
        for code in codes:
            inventory.setdefault(code, set()).add(rule)
    return {code: frozenset(placements) for code, placements in inventory.items()}


def allowed(
    placements: frozenset[Rule], mode: Mode, stage: str, severity: Severity, labelled: bool
) -> bool:
    """Does this mode permit the claimed stage, severity and subject?"""
    return any(
        rule.stage == stage
        and rule.severity == severity
        and (rule.mode is None or rule.mode == mode)
        and (not labelled or rule.subject == "public-or-redacted")
        for rule in placements
    )


def progress(
    stage: str, code: str, labelled: bool, expected: int | None, attempted: int, evaluated: int
) -> bool:
    """Independent minimum-work rules for recognised diagnostic identities."""
    match stage:
        case "input" if code in CSV_ADVISORIES:
            return evaluated == 1
        case "authority" if code in REGISTRATION_NOTES:
            return attempted > 0
        case "authority" if code in AUTHORITY_START:
            return attempted == 0
        case "authority" if code in REGISTRATION_INTERRUPTS | URL_INTERRUPTS or (
            labelled
            and code
            in HTTP_INTERRUPTS
            | API_INTERRUPTS
            | {"contradictory-rdap-registrants", "deadline-exceeded"}
        ):
            return attempted > evaluated
        case "bgp" | "currency" if (
            code
            in HTTP_INTERRUPTS
            | API_INTERRUPTS
            | RIPE_INTERRUPTS
            | SWEEP_INTERRUPTS
            | {"malformed-bgp-observation", "stale-bgp-observation", "malformed-main-reference"}
        ):
            return attempted > evaluated
        case "feeds" | "publication" if code == "authority-selection-mismatch":
            return attempted == 0
        case "publication" if code in SWEEP_INTERRUPTS:
            return expected is not None and expected > 0 and attempted == 0
        case "publication" if code == "publication-final-check-unavailable":
            return expected is not None and evaluated < expected
        case _:
            return True


def work_shape(
    stage: str, state: str, reason: str | None, expected: int | None, attempted: int, evaluated: int
) -> bool:
    """Work-count cases before checking dependency or receipt evidence."""
    if not 0 <= evaluated <= attempted <= (expected or 0):
        return False
    if state != "skipped" and stage in {"input", "bgp", "currency"} and expected not in {None, 1}:
        return False
    if state == "complete":
        return reason is None and expected == evaluated and evaluated > 0
    if state == "skipped":
        return reason in SKIPS and expected == (0 if reason in EMPTY_SKIPS else None)
    if state == "superseded":
        return reason == "stale-revision" and (
            (stage == "currency" and evaluated == 1) or (stage == "publication" and bool(expected))
        )
    return {
        "work-unknown": expected is None,
        "work-incomplete": expected is not None and evaluated < expected,
        "work-unfinished": expected == evaluated > 0,
        "work-id-unknown": True,
        "work-scope-mismatch": stage == "authority" or attempted == 0,
    }.get(reason or "", False)
