"""Handwritten v3 wire fixtures; no calls to report producers or the adapter."""

import json
from datetime import UTC, datetime, timedelta
from typing import Literal

from ip_geofeed.domain.networks import network
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.domain.reports import RunBinding

type Mode = Literal["audit", "publication"]
type Outcome = Literal["pass", "warning", "incomplete"]
type Object = dict[str, object]

REVISION = "c" * 40
BINDING = RunBinding(123, 2)
RUN_STAMP: Object = {"id": 123, "attempt": 2}
EVALUATED = datetime(2001, 1, 1, 0, 5, tzinfo=UTC)
TICK = timedelta(microseconds=1)
ATTEMPT = EvaluationWindow(EVALUATED - TICK, EVALUATED + TICK)
EVALUATION_DAY = EvaluationWindow(
    datetime(2001, 1, 1, tzinfo=UTC), datetime(2001, 1, 2, tzinfo=UTC)
)
OBSERVED: Object = {
    "scope": "ripe-ris-bgp-state",
    "snapshot_at": "2001-01-01T00:00:00Z",
    "evaluated_at": "2001-01-01T00:05:00Z",
    "snapshot_rows": 20,
    "collectors": 4,
    "matching_paths": 12,
    "prefixes": 7,
}
LEGACY_OBSERVED: Object = {
    "scope": "ripe-ris-bgp-state",
    "timestamp": "2001-01-01T00:00:00+00:00",
    "collectors": 4,
    "matching_paths": 12,
    "prefixes": 7,
}
COUNTS = ("snapshot_rows", "collectors", "matching_paths", "prefixes")
POLICY = b'{"version":1,"delegations":["8.8.8.128/25"],"https_ports":[]}'
SCOPE_FEED = b"8.8.8.0/24,,,,\r\n2001:0DB8:0000::/48,,,,\r\n" + b"".join(
    f"11.0.0.{i}/32,,,,\r\n".encode("ascii") for i in range(6)
)
OBLIGATIONS = InputObligations.derive(
    frozenset(
        network(value)
        for value in ("8.8.8.0/24", "2001:db8::/48", *(f"11.0.0.{i}/32" for i in range(6)))
    ),
    frozenset({network("8.8.8.128/25")}),
    SCOPE_FEED,
    POLICY,
)
MANAGED_OBLIGATIONS = InputObligations.derive(
    frozenset({network("8.8.8.0/24")}),
    frozenset(),
    b"8.8.8.0/24,,,,\r\n",
    b'{"version":1,"delegations":[],"https_ports":[]}',
)


def execution(
    state: str, reason: str | None, expected: int | None, attempted: int, evaluated: int
) -> Object:
    return {
        "state": state,
        "reason": reason,
        "work": {"expected": expected, "attempted": attempted, "evaluated": evaluated},
    }


def complete(count: int) -> Object:
    return execution("complete", None, count, count, count)


def document(
    mode: Mode,
    *,
    observations: object,
    prefixes: int = 7,
    unavailable: bool = False,
    authority: int = 9,
    selected: int = 3,
    managed: int = 2,
) -> Object:
    stages: Object = {"input": complete(1), "authority": complete(authority)}
    findings: list[Object] = []
    outcome: Outcome = "pass"
    if mode == "publication":
        stages.update(currency=complete(1), publication=complete(managed))
    else:
        stages.update(bgp=complete(1), feeds=complete(selected), rpki=complete(prefixes))
        if unavailable:
            outcome = "incomplete"
            stages["bgp"] = execution("incomplete", "work-incomplete", 1, 1, 0)
            stages["rpki"] = execution("skipped", "bgp-unavailable", None, 0, 0)
            findings.append({"stage": "bgp", "severity": "incomplete", "code": "http-timeout"})
        elif prefixes == 0:
            outcome = "warning"
            stages["rpki"] = execution("skipped", "no-observed-routes", 0, 0, 0)
            findings.append(
                {"stage": "bgp", "severity": "warning", "code": "no-observed-origin-routes"}
            )
    return {
        "version": 3,
        "mode": mode,
        "revision": REVISION,
        "outcome": outcome,
        "stages": stages,
        "observations": observations,
        "discovery": {"selected_urls": selected, "managed_urls": managed},
        "findings": findings,
    }


def encode(document: Object) -> str:
    return json.dumps(document, separators=(",", ":"))


def forwarded(document: Object, stamp: object = RUN_STAMP) -> str:
    # Do not use the adapter to construct evidence for the receiver oracle.
    return encode(document | {"run": stamp})


def child_output(raw: str) -> bytes:
    return (raw + "\n").encode("ascii")


def incomplete_payload(*modes: Mode) -> dict[str, str]:
    return {
        "title": "Geofeed validation findings",
        "state": "open",
        "body": "<!-- ip-geofeed-live-audit:v1 -->\n\n"
        "Current geofeed checks require attention.\n\n"
        + "".join(f"- `{mode}`: **incomplete** (missing or invalid report)\n" for mode in modes),
    }


def count_document(rows: int, collectors: int, paths: int, prefixes: int) -> Object:
    # Only vary the observation under test; co-vary RPKI scope to keep it valid.
    changed: Object = dict(zip(COUNTS, (rows, collectors, paths, prefixes), strict=True))
    return document("audit", observations=OBSERVED | changed, prefixes=prefixes)
