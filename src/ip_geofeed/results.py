"""Small, public-safe check results. No network, Git or workflow dependencies."""

import json
import re
from dataclasses import dataclass

from ip_geofeed.domain.common import CANDIDATE_LIMIT, SELECTED_URL_LIMIT, load_json, object_fields
from ip_geofeed.domain.networks import Network, network, public_ip
from ip_geofeed.domain.observations import SNAPSHOT_ROW_LIMIT

SHA = re.compile(r"[0-9a-f]{40}")
CURRENCY_CHECK_SECONDS = 45
PUBLICATION_WINDOW = 7200
MAX_BYTES = 32768
MAX_FINDINGS = 100
SCOPES = {"audit": ("authority", "feeds", "rpki"), "publication": ("authority", "feeds")}
LIMITS = {"authority": CANDIDATE_LIMIT, "feeds": SELECTED_URL_LIMIT, "rpki": SNAPSHOT_ROW_LIMIT}
EXIT = {"pass": 0, "warning": 0, "failure": 1, "incomplete": 2, "superseded": 3}

# Only these operator-facing labels cross the credential boundary. Protocol
# errors and arbitrary exception text are never used as issue content.
INFO = {"plaintext-whois-url-binding", "lease-supported-by-apnic-irr"}
WARNINGS = {
    "legacy-blank-country",
    "comma-in-locality",
    "noncanonical-ipv6",
    "lf-line-ending",
    "omitted-fields",
    "extra-fields-ignored",
    "no-observed-origin-routes",
    "owned-reference-undiscoverable",
    "no-managed-publications",
    "rdap-geofeed-media-type-missing",
}
FAILURES = {
    "invalid-input",
    "candidate-not-accepted-revision",
    "policy-not-accepted-revision",
    "lease-does-not-cover-row",
    "lease-invalid",
    "lease-no-irr",
    "lease-no-route",
    "leased-reference-missing",
    "feed-http-status",
    "fetched-feed-invalid",
    "rpki-invalid-asn",
    "rpki-invalid-length",
    "rpki-invalid-asn-and-length",
    "rpki-not-found",
    "publication-http-status",
    "publication-byte-mismatch",
}
GAPS = {
    "input-unavailable",
    "bgp-unavailable",
    "rpki-unavailable",
    "authority-unavailable",
    "feed-unavailable",
    "registry-query-count-limit",
    "registry-selection-limit",
    "publication-discovery-unavailable",
    "publication-currency-unavailable",
    "publication-fetch-unavailable",
    "publication-final-check-unavailable",
    "publication-mismatch-observed",
    "diagnosis-disputed",
    "detail-limit",
    "check-interrupted",
}
CODES = INFO | WARNINGS | FAILURES | GAPS


@dataclass(frozen=True, slots=True)
class RunBinding:
    """Identity supplied by Actions, never by the fetching child."""

    id: int
    attempt: int

    def __post_init__(self) -> None:
        if any(type(n) is not int or not 0 < n < 10**20 for n in (self.id, self.attempt)):
            raise ValueError("invalid run identity")


@dataclass(frozen=True, slots=True)
class Finding:
    """One fixed explanation and, when public, the network it concerns."""

    code: str
    prefix: Network | None = None


@dataclass(frozen=True, slots=True)
class Check:
    """Distinct work returned by a loop, not the number of log messages."""

    name: str
    expected: int | None
    evaluated: int

    @property
    def complete(self) -> bool:
        return self.expected is not None and self.expected == self.evaluated


@dataclass(frozen=True, slots=True)
class Result:
    """Terminal result of one operation; interrupted work outranks severity."""

    checks: tuple[Check, ...]
    findings: tuple[Finding, ...] = ()
    superseded: bool = False

    @property
    def outcome(self) -> str:
        if self.superseded:
            return "superseded"
        codes = {f.code for f in self.findings}
        if codes - CODES or codes & GAPS or any(not c.complete for c in self.checks):
            return "incomplete"
        if codes & FAILURES:
            return "failure"
        if not self.checks or any(c.expected == 0 and c.name == "authority" for c in self.checks):
            return "incomplete"
        if codes & WARNINGS or any(c.expected == 0 for c in self.checks):
            return "warning"
        return "pass"

    @property
    def exit_status(self) -> int:
        return EXIT[self.outcome]


def _compact(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    actionable = tuple(f for f in findings if f.code not in INFO)
    if len(actionable) <= MAX_FINDINGS:
        notices = tuple(dict.fromkeys(Finding(f.code) for f in findings if f.code in INFO))
        return (*actionable, *notices[: MAX_FINDINGS - len(actionable)])

    # Reserve one original record per code before spending space on repeats.
    # Keep failure records first, with input order stable within each group.
    budget = MAX_FINDINGS - 1
    ordered = sorted(
        (f for f in actionable if f.code != "detail-limit"), key=lambda f: f.code not in FAILURES
    )
    representatives: dict[str, Finding] = {}
    for finding in ordered:
        representatives.setdefault(finding.code, finding)
    keep = set(tuple(representatives.values())[:budget])
    for finding in ordered:
        if len(keep) == budget:
            break
        keep.add(finding)
    return (*(f for f in ordered if f in keep), Finding("detail-limit"))


def _public(result: Result) -> Result:
    # Redact after classification. Never clip a long problem list to a pass.
    # If one pending query is claimed both anonymously and by name, neither
    # attribution is reliable. Keep unrelated results, never infer a winner.
    pending = any(
        c.name == "authority" and c.expected is not None and c.expected - c.evaluated == 1
        for c in result.checks
    )
    claims = {f.prefix for f in result.findings if f.code == "authority-unavailable"}
    retained = result.findings
    if pending and None in claims and len(claims) > 1:
        retained = (
            *(f for f in retained if f.code != "authority-unavailable"),
            Finding("diagnosis-disputed"),
        )
    findings = tuple(
        dict.fromkeys(
            Finding(
                f.code, f.prefix if f.prefix and public_ip(str(f.prefix.network_address)) else None
            )
            for f in retained
        )
    )
    if len(findings) > MAX_FINDINGS:
        findings = _compact(findings)
    return Result(result.checks, findings, result.superseded)


def encode(result: Result, mode: str, revision: str, run: RunBinding | None = None) -> str:
    """Encode one bounded ASCII line; caller supplies the trusted invocation."""
    result = _public(result)
    doc = {
        "version": 1,
        "job": mode,
        "revision": revision,
        "run": [run.id, run.attempt] if run else None,
        "outcome": result.outcome,
        "complete": result.outcome in {"pass", "warning", "failure"},
        "checks": [[c.name, c.expected, c.evaluated] for c in result.checks],
        "findings": [[f.code, str(f.prefix) if f.prefix else None] for f in result.findings],
    }
    raw = json.dumps(doc, separators=(",", ":"))
    if len(raw) > MAX_BYTES:
        raise ValueError("oversized check result")
    return raw


def _check(row: object) -> Check:
    if not isinstance(row, list) or len(row) != 3:
        raise ValueError("invalid check")
    name, expected, evaluated = row
    if not isinstance(name, str) or name not in LIMITS or type(evaluated) is not int:
        raise ValueError("invalid check")
    if expected is None:
        if evaluated != 0:
            raise ValueError("work without scope")
    elif type(expected) is not int or not 0 <= evaluated <= expected <= LIMITS[name]:
        raise ValueError("invalid scope")
    return Check(name, expected, evaluated)


def _finding(row: object) -> Finding:
    if not isinstance(row, list) or len(row) != 2:
        raise ValueError("invalid finding")
    code, prefix = row
    if not isinstance(code, str) or code not in CODES:
        raise ValueError("unknown finding")
    if prefix is None:
        return Finding(code)
    if not isinstance(prefix, str):
        raise ValueError("invalid network")
    parsed = network(prefix)
    if str(parsed) != prefix or not public_ip(str(parsed.network_address)):
        raise ValueError("non-public or non-canonical network")
    return Finding(code, parsed)


def decode(raw: str, mode: str, revision: str, run: RunBinding | None = None) -> Result:
    """Reject other jobs, attempts, noncanonical JSON and unaccounted success."""
    if (
        not raw.isascii()
        or len(raw) > MAX_BYTES
        or mode not in SCOPES
        or not SHA.fullmatch(revision)
    ):
        raise ValueError("invalid invocation")
    try:
        doc = object_fields(load_json(raw))
    except RecursionError:
        raise ValueError("invalid nesting") from None
    checks, findings = doc.get("checks"), doc.get("findings")
    if (
        not isinstance(checks, list)
        or not isinstance(findings, list)
        or len(findings) > MAX_FINDINGS
    ):
        raise ValueError("invalid result")
    result = Result(
        tuple(map(_check, checks)),
        tuple(map(_finding, findings)),
        doc.get("outcome") == "superseded",
    )
    names = tuple(c.name for c in result.checks)
    if names != SCOPES[mode] and (names or result.outcome not in {"failure", "incomplete"}):
        raise ValueError("missing or unexpected check")
    if result.superseded and mode != "publication":
        raise ValueError("unexpected supersession")
    # This is a private, single-producer channel. Comparing the bounded canonical
    # encoding also excludes extra fields, booleans for integers and old schemas.
    if encode(result, mode, revision, run) != raw:
        raise ValueError("inconsistent result or stale invocation")
    return result
