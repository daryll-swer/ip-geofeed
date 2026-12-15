"""Prove that isolated evidence-guard omissions change the recovery decision."""

import socket
import unittest
from collections.abc import Callable
from datetime import timedelta
from itertools import product
from typing import Literal
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.observations import EvaluationWindow, ObservationEvidence
from ip_geofeed.evidence import decoding, execution_checks
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.github import issues
from ip_geofeed.github.currency import MainRefReader
from ip_geofeed.github.ref_channel import (
    BEFORE_SWEEP,
    CHECK,
    CURRENT,
    DISCOVER,
    FINAL,
    POLL,
    START_SWEEP,
)
from ip_geofeed.networking.deadlines import FetchError
from tests.support import wire
from tools import live_checks

_PUBLICATION = wire.document("publication", observations={})
_AUDIT = wire.document("audit", observations=wire.OBSERVED)
_ISSUE = issues.TrackingIssue(42, "Tracking", "Earlier", "open", None)
_CLOSE = {"state": "closed", "state_reason": "completed"}
_REFRESH_REQUIRED = "publication-refresh-required"


def _observe_attempt() -> EvaluationWindow:
    return wire.ATTEMPT


class GuardSensitivityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch(
                "ip_geofeed.geofeed.scope.read_revision_inputs",
                return_value=(wire.SCOPE_FEED, wire.POLICY),
            )
        )

    def _recover(
        self,
        *,
        audit: str = wire.forwarded(_AUDIT),
        publication: str = wire.forwarded(_PUBLICATION),
        invalid: wire.Mode | None = None,
        current: Callable[[], EvaluationWindow] = _observe_attempt,
    ) -> None:
        client = Mock(spec=issues.Issues)
        client.api = Mock(pauses=0)
        client.find.return_value = _ISSUE
        action = issues.update(client, current, audit, publication, wire.REVISION, run=wire.BINDING)
        self.assertEqual(action, "closed" if invalid is None else "updated")
        client.write.assert_called_once_with(
            _ISSUE, _CLOSE if invalid is None else wire.incomplete_payload(invalid)
        )

    def test_impossible_observation_stays_invalid_when_rpki_count_also_shrinks(self) -> None:
        valid = wire.count_document(5, 2, 3, 2)
        # Shrink the distinct prefix count and RPKI work together. Paths now exceed rows.
        impossible = wire.count_document(2, 2, 3, 1)
        bad = wire.forwarded(impossible)
        self._recover(audit=wire.forwarded(valid))
        self._recover(audit=bad, invalid="audit")
        with self.assertRaisesRegex(ValueError, "missing or invalid report"):
            live_checks._validated_report(
                wire.child_output(wire.encode(impossible)),
                "audit",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                audit_window=wire.ATTEMPT,
            )

        with patch.object(ObservationEvidence, "__post_init__", return_value=None):
            stamped = live_checks._validated_report(
                wire.child_output(wire.encode(impossible)),
                "audit",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            ).line
            self.assertEqual(stamped, bad)
            self._recover(audit=stamped)
            # The independent work obligation still rejects inconsistent RPKI scope.
            wrong_work = wire.document("audit", observations=wire.OBSERVED, prefixes=1)
            self._recover(audit=wire.forwarded(wrong_work), invalid="audit")

    def test_observed_routes_cannot_be_under_planned_or_marked_unavailable(self) -> None:
        self._recover()
        for work in (wire.complete(1), wire.execution("skipped", "bgp-unavailable", None, 0, 0)):
            with self.subTest(work=work):
                stages = {
                    "input": wire.complete(1),
                    "authority": wire.complete(9),
                    "bgp": wire.complete(1),
                    "feeds": wire.complete(3),
                    "rpki": work,
                }
                bad = wire.forwarded({**_AUDIT, "stages": stages})
                self._recover(audit=bad, invalid="audit")
                with patch.object(execution_checks, "_check_route_work", return_value=None):
                    self._recover(audit=bad)
                    # Removing the work comparison cannot excuse internally impossible evidence.
                    impossible = wire.count_document(2, 2, 3, 1)
                    self._recover(audit=wire.forwarded(impossible), invalid="audit")

    def test_correlated_clock_shift_needs_independent_adapter_and_attempt_checks(self) -> None:
        # Both snapshots are exactly 12 h old at evaluation, not at publication.
        valid = wire.document(
            "audit", observations=wire.OBSERVED | {"snapshot_at": "2000-12-31T12:05:00Z"}
        )
        replay = wire.document(
            "audit",
            observations=wire.OBSERVED
            | {"snapshot_at": "2000-12-31T12:04:57Z", "evaluated_at": "2001-01-01T00:04:57Z"},
        )
        delayed = EvaluationWindow(wire.ATTEMPT.start, wire.EVALUATED + timedelta(hours=2))

        def forward(document: wire.Object) -> str:
            return live_checks._validated_report(
                wire.child_output(wire.encode(document)),
                "audit",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            ).line

        self._recover(audit=forward(valid), current=lambda: delayed)
        with self.assertRaises(ValueError):
            forward(replay)
        with patch.object(EvaluationWindow, "includes", return_value=True):
            stale = forward(replay)
        self.assertEqual(stale, wire.forwarded(replay))
        self._recover(audit=stale, current=lambda: delayed, invalid="audit")
        with patch.object(issues, "_in_attempt", return_value=True):
            self._recover(audit=stale, current=lambda: delayed)

    def test_attempt_window_must_still_support_recovery_immediately_before_write(self) -> None:
        self._recover()
        client = Mock(spec=issues.Issues)
        client.api = Mock(pauses=0)
        client.find.return_value = _ISSUE
        moved = EvaluationWindow(wire.ATTEMPT.start, wire.EVALUATED - wire.TICK)
        with self.assertRaisesRegex(FetchError, "workflow-report-window-changed"):
            issues.update(
                client,
                Mock(side_effect=(wire.ATTEMPT, moved)),
                wire.forwarded(_AUDIT),
                wire.forwarded(_PUBLICATION),
                wire.REVISION,
                run=wire.BINDING,
            )
        client.find.assert_called_once_with()
        client.write.assert_not_called()
        with patch.object(issues, "_in_attempt", side_effect=(True, True)) as window_check:
            self._recover(current=Mock(side_effect=(wire.ATTEMPT, moved)))
        self.assertEqual(window_check.call_count, 2)

    def test_matching_sha_does_not_excuse_a_prior_attempt_binding(self) -> None:
        self._recover()
        prior = wire.forwarded(_PUBLICATION, {"id": wire.BINDING.id, "attempt": 1})
        noninteger = wire.forwarded(_PUBLICATION, {"id": wire.BINDING.id, "attempt": True})
        self._recover(publication=prior, invalid="publication")
        # Force only the equality operand to match; schema and integer checks still run.
        with patch.object(decoding, "RunBinding", return_value=wire.BINDING) as binding:
            self._recover(publication=prior)
            binding.assert_any_call(wire.BINDING.id, 1)
            self._recover(publication=noninteger, invalid="publication")

    def test_positive_retries_do_not_substitute_for_explicit_final_currency(self) -> None:
        def session_for(requests: tuple[bytes, ...]) -> live_checks._ReferenceSession:
            reader = Mock(spec=MainRefReader)
            reader.current.return_value = True
            session = live_checks._ReferenceSession(reader)
            parent, child = socket.socketpair()
            with parent, child:
                parent.settimeout(1)
                child.settimeout(1)
                for request in requests:
                    child.sendall(request)
                    self.assertTrue(session.serve(parent))
                    self.assertEqual(child.recv(1), CURRENT)
            self.assertEqual(reader.current.call_count, len(requests) - requests.count(START_SWEEP))
            return session

        def forward(session: live_checks._ReferenceSession) -> str:
            return live_checks._validated_report(
                wire.child_output(wire.encode(_PUBLICATION)),
                "publication",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                session=session,
                run=wire.BINDING,
            ).line

        # Initial and two managed URL polls are necessary; the fourth reply has a distinct role.
        self._recover(
            publication=forward(session_for((DISCOVER, BEFORE_SWEEP, START_SWEEP, POLL, FINAL)))
        )
        retries = session_for((DISCOVER, BEFORE_SWEEP, START_SWEEP, POLL, CHECK))
        with self.assertRaises(ValueError):
            forward(retries)
        self._recover(publication="", invalid="publication")
        with patch.object(retries, "final_accepted", True):
            self._recover(publication=forward(retries))

        short = session_for((DISCOVER, BEFORE_SWEEP, START_SWEEP))
        with patch.object(short, "final_accepted", True), self.assertRaises(ValueError):
            forward(short)

    def test_publication_negative_requires_rediscovery_not_an_extra_sweep_guard(self) -> None:
        sweep = (DISCOVER, BEFORE_SWEEP, START_SWEEP)
        for code, generation, extra_guard in product(
            (
                "publication-byte-mismatch",
                "publication-http-status",
                "managed-publication-requires-crlf",
            ),
            (1, 2),
            (False, True),
        ):
            with self.subTest(code=code, generation=generation, extra_guard=extra_guard):
                reader = Mock(spec=MainRefReader)
                reader.current.return_value = True
                session = live_checks._ReferenceSession(reader)
                channel = Mock(spec=socket.socket)
                for request in (
                    sweep * generation + ((BEFORE_SWEEP,) if extra_guard else ()) + (FINAL,)
                ):
                    channel.recv.return_value = request
                    self.assertTrue(session.serve(channel))
                    channel.sendall.assert_called_with(CURRENT)
                document = wire.document(
                    "publication", observations={}, authority=1, selected=1, managed=1
                ) | {
                    "outcome": "failure",
                    "findings": [{"stage": "publication", "severity": "failure", "code": code}],
                }
                data = object_fields(load_json(wire.encode(document)))
                object_fields(data["receipts"])["generation"] = generation
                self.assert_publication_handoff(
                    wire.encode(data),
                    code,
                    "failure",
                    session,
                    notice=_REFRESH_REQUIRED if generation == 1 else None,
                )

    def test_publication_negative_survives_unavailable_receipts_but_is_not_conclusive(self) -> None:
        code = "publication-byte-mismatch"
        document = wire.document(
            "publication", observations={}, authority=1, selected=1, managed=1
        ) | {"findings": [{"stage": "publication", "severity": "failure", "code": code}]}
        self.assert_publication_handoff(
            wire.unprojectable(document), code, "incomplete", None, notice=_REFRESH_REQUIRED
        )

    def test_rediscovery_without_corroborated_completion_is_only_an_observation(self) -> None:
        code = "publication-byte-mismatch"
        document = wire.document(
            "publication", observations={}, authority=1, selected=1, managed=1
        ) | {
            "outcome": "failure",
            "findings": [{"stage": "publication", "severity": "failure", "code": code}],
        }
        data = object_fields(load_json(wire.encode(document)))
        object_fields(data["receipts"])["generation"] = 2
        # A slow initial discovery may require immediate rediscovery. Only
        # the refreshed selection must have a sweep and final confirmation.
        reader = Mock(spec=MainRefReader)
        reader.current.return_value = True
        session = live_checks._ReferenceSession(reader)
        channel = Mock(spec=socket.socket)
        for request in (DISCOVER, DISCOVER, BEFORE_SWEEP, START_SWEEP, FINAL):
            channel.recv.return_value = request
            self.assertTrue(session.serve(channel))
        self.assert_publication_handoff(wire.encode(data), code, "failure", session, notice=None)

        data["outcome"] = "incomplete"
        stages = object_fields(data["stages"])
        for stage in ("currency", "publication"):
            with self.subTest(stage=stage):
                original = stages[stage]
                stages[stage] = object_fields(original) | {
                    "state": "incomplete",
                    "reason": "work-unfinished",
                }
                self.assert_publication_handoff(
                    wire.encode(data),
                    code,
                    "incomplete",
                    live_checks._ReferenceSession(reader),
                    notice="publication-confirmation-unverified",
                )
                stages[stage] = original

    def assert_publication_handoff(
        self,
        raw: str,
        code: str,
        outcome: Literal["failure", "incomplete"],
        session: live_checks._ReferenceSession | None,
        *,
        notice: str | None,
    ) -> None:
        self.assertEqual(validate_report(raw, "publication", wire.REVISION), outcome)
        with patch.object(live_checks, "_stderr") as diagnostics:
            forwarded = live_checks._validated_report(
                wire.child_output(raw),
                "publication",
                wire.REVISION,
                1 if outcome == "failure" else 2,
                obligations=wire.MANAGED_OBLIGATIONS,
                session=session,
                run=wire.BINDING,
            )
        self.assertEqual(forwarded.line, wire.forwarded(object_fields(load_json(raw))))
        self.assertEqual(forwarded.log_problem, notice)
        audit = wire.forwarded(
            wire.document("audit", observations=wire.OBSERVED, authority=1, selected=1, managed=1)
        )
        client = Mock(spec=issues.Issues)
        client.api = Mock(pauses=0)
        client.find.return_value = _ISSUE
        with patch.object(issues, "revision_obligations", return_value=wire.MANAGED_OBLIGATIONS):
            self.assertEqual(
                issues.update(
                    client, _observe_attempt, audit, forwarded.line, wire.REVISION, run=wire.BINDING
                ),
                "updated",
            )
        client.write.assert_called_once()
        payload = client.write.call_args.args[1]
        self.assertEqual(payload["state"], "open")
        body = payload["body"]
        if notice is not None:
            marker = f"`publication/publication`: **incomplete** (`{notice}`)"
            detail = f"`{code}` (observed)"
            for rendered in (body, "\n".join(call.args[0] for call in diagnostics.call_args_list)):
                self.assertIn(marker, rendered)
                self.assertIn(detail, rendered)
                self.assertNotIn("`publication/publication`: **failure**", rendered)
        else:
            self.assertIn("`publication/publication`: **failure**", body)
            self.assertIn(f"`{code}` (failure)", body)
            self.assertNotIn(_REFRESH_REQUIRED, body)
            diagnostics.assert_not_called()
