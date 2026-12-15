"""Independent v4 wire and recovery oracles; retain the previous test IDs."""

import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from io import StringIO
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.domain.reports import RunBinding
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.github.issues import TrackingIssue, update
from ip_geofeed.networking.deadlines import FetchError
from tests.support.wire import (
    ATTEMPT,
    BINDING,
    COUNTS,
    EVALUATED,
    EVALUATION_DAY,
    LEGACY_OBSERVED,
    OBLIGATIONS,
    OBSERVED,
    POLICY,
    REVISION,
    RUN_STAMP,
    SCOPE_FEED,
    TICK,
    Mode,
    Object,
    Outcome,
    child_output,
    count_document,
    encode,
    forwarded,
    incomplete_payload,
)
from tests.support.wire import document as wire_document
from tools import live_checks


class EvidenceV3Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch(
                "ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(SCOPE_FEED, POLICY)
            )
        )

    def test_paired_complete_reports_cannot_self_declare_authority_counts(self) -> None:
        earlier = TrackingIssue(42, "Tracking", "Earlier", "open", None)
        for audit, publication in ((9, 9), (1, 9), (9, 1), (1, 1), (10, 10)):
            with self.subTest(audit=audit, publication=publication):
                client = Mock()
                client.find.return_value = earlier
                action = update(
                    client,
                    lambda: ATTEMPT,
                    forwarded(wire_document("audit", observations=OBSERVED, authority=audit)),
                    forwarded(wire_document("publication", observations={}, authority=publication)),
                    REVISION,
                    run=BINDING,
                )
                self.assertEqual(action, "closed" if audit == publication == 9 else "updated")

    def accepted(
        self,
        mode: Mode,
        document: Object,
        outcome: Outcome = "pass",
        *,
        window: EvaluationWindow | None = ATTEMPT,
    ) -> None:
        raw = encode(document)
        code = 2 if outcome == "incomplete" else 0
        self.assertEqual(validate_report(raw, mode, REVISION), outcome)
        frame = child_output(raw)
        self.assertEqual(
            live_checks._validated_report(
                frame, mode, REVISION, code, obligations=OBLIGATIONS, audit_window=window
            ).line,
            raw,
        )
        with self.assertRaises(ValueError):
            live_checks._validated_report(
                frame,
                mode,
                REVISION,
                0 if code else 2,
                obligations=OBLIGATIONS,
                audit_window=window,
            )

    def rejected(
        self, mode: Mode, raw: str, status: int = 0, *, window: EvaluationWindow = ATTEMPT
    ) -> None:
        with self.assertRaisesRegex(ValueError, "invalid report"):
            validate_report(raw, mode, REVISION)
        with self.assertRaises(ValueError):
            live_checks._validated_report(
                child_output(raw),
                mode,
                REVISION,
                status,
                obligations=OBLIGATIONS,
                audit_window=window,
            )

    def test_only_integer_v3_accepted_in_both_modes(self) -> None:
        for mode in ("audit", "publication"):
            good = wire_document(mode, observations=OBSERVED if mode == "audit" else {})
            with self.subTest(mode=mode, version=4):
                self.accepted(mode, good, window=ATTEMPT if mode == "audit" else None)
            for version in (2, 3, 4.0, "4", True, None, 5):
                with self.subTest(mode=mode, version=version):
                    self.rejected(mode, encode(good | {"version": version}))
            with self.subTest(mode=mode, version="legacy report"):
                legacy = good | {"version": 2}
                if mode == "audit":
                    legacy["observations"] = LEGACY_OBSERVED
                self.rejected(mode, encode(legacy))

    def test_correlated_count_boundaries_and_distinct_rpki_scope(self) -> None:
        controls: tuple[tuple[tuple[int, int, int, int], Outcome], ...] = (
            ((0, 0, 0, 0), "warning"),
            ((1, 1, 0, 0), "warning"),
            ((1, 1, 1, 1), "pass"),
            ((3, 3, 1, 1), "pass"),  # Non-origin rows still identify collectors.
            ((30_000, 1_000, 30_000, 30_000), "pass"),
            ((30_000, 1_000, 30_000, 1), "pass"),  # Repeated paths, one distinct prefix.
        )
        for counts, outcome in controls:
            with self.subTest(valid=counts):
                self.accepted("audit", count_document(*counts), outcome)
        for counts in (
            (30_001, 1_000, 30_000, 30_000),
            (30_000, 1_001, 30_000, 30_000),
            (30_000, 1_000, 30_001, 30_000),
            (1, 2, 1, 1),
            (0, 1, 0, 0),
            (1, 0, 0, 0),
            (2, 1, 1, 2),
            (1, 1, 1, 0),
            (1, 1, 0, 1),
        ):
            with self.subTest(invalid=counts):
                self.rejected("audit", encode(count_document(*counts)))
        wrong_work = OBSERVED | {"prefixes": 1, "matching_paths": 2}
        self.accepted("audit", wire_document("audit", observations=wrong_work, prefixes=1))
        self.rejected("audit", encode(wire_document("audit", observations=wrong_work, prefixes=2)))

    def test_count_types_are_strict_even_when_numerically_equal(self) -> None:
        for count, confused, outcome in ((0, False, "warning"), (1, True, "pass")):
            valid = OBSERVED | dict.fromkeys(COUNTS, count)
            doc = wire_document("audit", observations=valid, prefixes=count)
            self.assertEqual(validate_report(encode(doc), "audit", REVISION), outcome)
            for field, value in product(COUNTS, (confused, float(count), str(count), None, -1)):
                with self.subTest(count=count, field=field, value=value):
                    self.rejected("audit", encode(doc | {"observations": valid | {field: value}}))

    def test_age_uses_reported_evaluation_with_exact_inclusive_boundaries(self) -> None:
        for snapshot, evaluated, valid in (
            ("00:05:00Z", "00:00:00Z", True),
            ("00:05:00.000001Z", "00:00:00Z", False),
            ("00:05:00Z", "00:00:00.000001Z", True),
            ("00:00:00Z", "00:00:00Z", True),
            ("00:00:00Z", "11:59:59.999999Z", True),
            ("00:00:00Z", "12:00:00Z", True),
            ("00:00:00.000001Z", "12:00:00.000001Z", True),
            ("00:00:00Z", "12:00:00.000001Z", False),
        ):
            with self.subTest(snapshot=snapshot, evaluated=evaluated):
                # Historic instants: do not time freshness against reconciliation or wall time.
                obs = OBSERVED | {
                    "snapshot_at": f"2001-01-01T{snapshot}",
                    "evaluated_at": f"2001-01-01T{evaluated}",
                }
                doc = wire_document("audit", observations=obs)
                if valid:
                    self.accepted("audit", doc, window=EVALUATION_DAY)
                else:
                    self.rejected("audit", encode(doc), window=EVALUATION_DAY)

    def test_timestamps_require_canonical_utc_z_on_both_fields(self) -> None:
        invalid = (
            "2001-01-01T00:02:00+00:00",
            "2001-01-01T01:02:00+01:00",
            "2001-01-01T00:02:00z",
            "2001-01-01T00:02:00",
            "2001-01-01 00:02:00Z",
            "20010101T000200Z",
            "2001-01-01T00:02Z",
            "2001-01-01T00:02:00,000001Z",
            "2001-01-01T00:02:00Z ",
            "2001-02-29T00:02:00Z",
            "2001-01-01T00:02:60Z",
            978_307_320,
            None,
        )
        for field, value in product(("snapshot_at", "evaluated_at"), invalid):
            with self.subTest(field=field, value=value):
                doc = wire_document("audit", observations=OBSERVED | {field: value})
                self.rejected("audit", encode(doc), window=EVALUATION_DAY)

    def test_observation_shape_absence_and_duplicate_keys(self) -> None:
        empty = wire_document("audit", observations={}, unavailable=True)
        self.accepted("audit", empty, "incomplete", window=None)
        self.rejected("audit", encode(empty | {"observations": OBSERVED}), 2)
        self.rejected("publication", encode(wire_document("publication", observations=OBSERVED)))
        invalid: list[object] = [{}, None, [], OBSERVED | {"timestamp": "2001-01-01T00:00:00Z"}]
        invalid.append(OBSERVED | {"scope": "unknown"})
        invalid.extend({k: v for k, v in OBSERVED.items() if k != key} for key in OBSERVED)
        for index, observation in enumerate(invalid):
            with self.subTest(invalid_shape=index):
                self.rejected("audit", encode(wire_document("audit", observations=observation)))
        raw = encode(wire_document("audit", observations=OBSERVED))
        for before, after in (
            ('"version":4', '"version":4,"version":4'),
            ('"snapshot_rows":20', '"snapshot_rows":20,"snapshot_rows":20'),
            ('"snapshot_rows":20', '"snapshot_rows":0,"snapshot_rows":20'),
        ):
            with self.subTest(duplicate=after):
                self.assertEqual(raw.count(before), 1)
                self.rejected("audit", raw.replace(before, after, 1))

    def test_only_two_current_valid_passes_write_a_close_payload(self) -> None:
        audit = wire_document("audit", observations=OBSERVED)
        publication = wire_document("publication", observations={})
        legacy_audit = audit | {
            "version": 2,
            "observations": LEGACY_OBSERVED | {"collectors": 1_001},
        }
        legacy_publication = publication | {"version": 2}
        cases: tuple[tuple[Object, Object, tuple[Mode, ...]], ...] = (
            (audit, publication, ()),
            (legacy_audit, publication, ("audit",)),
            (audit, legacy_publication, ("publication",)),
            (legacy_audit, legacy_publication, ("audit", "publication")),
            (audit | {"observations": OBSERVED | {"snapshot_rows": 11}}, publication, ("audit",)),
            (audit | {"observations": OBSERVED | {"collectors": 0}}, publication, ("audit",)),
            (
                audit
                | {"observations": OBSERVED | {"evaluated_at": "2001-01-01T12:00:00.000001Z"}},
                publication,
                ("audit",),
            ),
            (audit, publication | {"observations": OBSERVED}, ("publication",)),
        )
        earlier = TrackingIssue(42, "Tracking", "Earlier", "open", None)
        for index, (left, right, invalid_modes) in enumerate(cases):
            with self.subTest(case=index):
                issues = Mock()
                issues.find.return_value = earlier
                action = update(
                    issues,
                    lambda: ATTEMPT,
                    forwarded(left),
                    forwarded(right),
                    REVISION,
                    run=BINDING,
                )
                if not invalid_modes:
                    self.assertEqual(action, "closed")
                    issues.write.assert_called_once_with(
                        earlier, {"state": "closed", "state_reason": "completed"}
                    )
                else:
                    self.assertEqual(action, "updated")
                    issues.write.assert_called_once_with(
                        earlier, incomplete_payload(*invalid_modes)
                    )
        issues = Mock()
        self.assertEqual(
            update(
                issues,
                lambda: None,
                forwarded(audit),
                forwarded(publication),
                REVISION,
                run=BINDING,
            ),
            "superseded",
        )
        issues.find.assert_not_called()
        issues.write.assert_not_called()

    def test_closure_uses_the_exact_current_attempt_at_both_reads(self) -> None:
        audit = forwarded(wire_document("audit", observations=OBSERVED))
        publication = forwarded(wire_document("publication", observations={}))
        earlier = TrackingIssue(42, "Tracking", "Earlier", "open", None)
        before_attempt = EvaluationWindow(EVALUATED + TICK, EVALUATED + 2 * TICK)
        after_attempt = EvaluationWindow(ATTEMPT.start, EVALUATED - TICK)
        for window, expected in (
            (EvaluationWindow(ATTEMPT.start, EVALUATED), "closed"),
            (EvaluationWindow(EVALUATED, ATTEMPT.end), "closed"),
            (before_attempt, "updated"),
            (after_attempt, "updated"),
        ):
            with self.subTest(window=window):
                issues = Mock()
                issues.find.return_value = earlier
                current = Mock(side_effect=(window, window))
                self.assertEqual(
                    update(issues, current, audit, publication, REVISION, run=BINDING), expected
                )
                self.assertEqual(current.call_count, 2)
                payload = (
                    {"state": "closed", "state_reason": "completed"}
                    if expected == "closed"
                    else incomplete_payload("audit")
                )
                issues.write.assert_called_once_with(earlier, payload)

        for first, second in (
            (ATTEMPT, before_attempt),
            (ATTEMPT, EvaluationWindow(EVALUATED, ATTEMPT.end)),  # New attempt still encloses it.
            (ATTEMPT, after_attempt),  # Same attempt start, no longer encloses it.
            (after_attempt, ATTEMPT),  # A stale audit becoming eligible also needs a new decision.
        ):
            with self.subTest(first=first, second=second):
                issues = Mock()
                issues.find.return_value = earlier
                current = Mock(side_effect=(first, second))
                with self.assertRaisesRegex(FetchError, "workflow-report-window-changed"):
                    update(issues, current, audit, publication, REVISION, run=BINDING)
                issues.find.assert_called_once_with()
                issues.write.assert_not_called()

        for latest, expected in (
            (None, "superseded"),
            (EvaluationWindow(ATTEMPT.start, ATTEMPT.end + TICK), "closed"),
        ):
            with self.subTest(rechecked=latest):
                issues = Mock()
                issues.find.return_value = earlier
                current = Mock(side_effect=(ATTEMPT, latest))
                self.assertEqual(
                    update(issues, current, audit, publication, REVISION, run=BINDING), expected
                )
                self.assertEqual(current.call_count, 2)
                if expected == "closed":
                    issues.write.assert_called_once_with(
                        earlier, {"state": "closed", "state_reason": "completed"}
                    )
                else:
                    issues.write.assert_not_called()

    def test_same_revision_reports_must_belong_to_the_current_run_and_attempt(self) -> None:
        modes: tuple[Mode, ...] = ("audit", "publication")
        documents = {
            mode: wire_document(mode, observations=OBSERVED if mode == "audit" else {})
            for mode in modes
        }
        current = {mode: forwarded(document) for mode, document in documents.items()}
        earlier = TrackingIssue(42, "Tracking", "Earlier", "open", None)
        wrong_stamps: dict[str, object] = {
            "same run, previous attempt": {"id": 123, "attempt": 1},
            "same run, future attempt": {"id": 123, "attempt": 3},
            "another run, same attempt": {"id": 124, "attempt": 2},
            "missing id": {"attempt": 2},
            "missing attempt": {"id": 123},
            "null stamp": None,
            "float id": {"id": 123.0, "attempt": 2},
            "float attempt": {"id": 123, "attempt": 2.0},
            "extra field": RUN_STAMP | {"revision": REVISION},
        }
        for mode in modes:
            document = documents[mode]
            mutants = {case: forwarded(document, stamp) for case, stamp in wrong_stamps.items()}
            mutants["missing stamp"] = encode(document)
            for case, mutant in mutants.items():
                with self.subTest(mode=mode, case=case):
                    reports = current | {mode: mutant}
                    issues = Mock()
                    issues.find.return_value = earlier
                    action = update(
                        issues,
                        lambda: ATTEMPT,
                        reports["audit"],
                        reports["publication"],
                        REVISION,
                        run=BINDING,
                    )
                    self.assertEqual(action, "updated")
                    issues.write.assert_called_once_with(earlier, incomplete_payload(mode))

        # Simulate a selective rerun reusing both outputs, then a full rerun
        # exporting two fresh stamps. The SHA and evaluation window never change.
        previous = {
            mode: forwarded(doc, {"id": 123, "attempt": 1}) for mode, doc in documents.items()
        }
        for case, reports, binding, expected in (
            ("first run attempt", previous, RunBinding(123, 1), "closed"),
            ("reuse both previous outputs", previous, BINDING, "updated"),
            ("fresh outputs on rerun", current, BINDING, "closed"),
        ):
            with self.subTest(case=case):
                issues = Mock()
                issues.find.return_value = earlier
                action = update(
                    issues,
                    lambda: ATTEMPT,
                    reports["audit"],
                    reports["publication"],
                    REVISION,
                    run=binding,
                )
                self.assertEqual(action, expected)
                payload = (
                    {"state": "closed", "state_reason": "completed"}
                    if expected == "closed"
                    else incomplete_payload(*modes)
                )
                issues.write.assert_called_once_with(earlier, payload)

    def test_adapter_stamps_both_modes_and_rejects_child_supplied_bindings(self) -> None:
        for mode in ("audit", "publication"):
            document = wire_document(mode, observations=OBSERVED if mode == "audit" else {})
            child = encode(document)
            for binding, stamp in (
                (RunBinding(123, 1), {"id": 123, "attempt": 1}),
                (BINDING, RUN_STAMP),
            ):
                with self.subTest(mode=mode, attempt=binding.attempt):
                    stamped = forwarded(document, stamp)
                    self.assertEqual(validate_report(child, mode, REVISION), "pass")
                    self.assertEqual(
                        live_checks._validated_report(
                            child_output(child),
                            mode,
                            REVISION,
                            0,
                            obligations=OBLIGATIONS,
                            audit_window=ATTEMPT,
                            run=binding,
                        ).line,
                        stamped,
                    )
                    self.assertEqual(validate_report(stamped, mode, REVISION, run=binding), "pass")
                    with self.assertRaises(ValueError):
                        live_checks._validated_report(
                            child_output(stamped),
                            mode,
                            REVISION,
                            0,
                            obligations=OBLIGATIONS,
                            audit_window=ATTEMPT,
                            run=binding,
                        )

    def test_adapter_does_not_export_impossible_evidence_even_with_exit_zero(self) -> None:
        document = wire_document("audit", observations=OBSERVED)
        valid = encode(document)
        stamped = forwarded(document)
        impossible = OBSERVED | {"prefixes": 7, "matching_paths": 12, "snapshot_rows": 11}
        bad = encode(wire_document("audit", observations=impossible))
        with TemporaryDirectory() as directory:
            for case, raw, window, expected in (
                ("valid", valid, ATTEMPT, 0),
                ("impossible", bad, ATTEMPT, 2),
                (
                    "outside worker lifetime",
                    valid,
                    EvaluationWindow(
                        EVALUATED + timedelta(seconds=3), EVALUATED + timedelta(seconds=4)
                    ),
                    2,
                ),
            ):
                output = Path(directory) / case
                with (
                    self.subTest(case=case),
                    patch.object(live_checks, "ROOT", Path(directory)),
                    patch.object(
                        live_checks, "_capture", return_value=(child_output(raw), 0, window)
                    ),
                    redirect_stdout(StringIO()) as stdout,
                    redirect_stderr(StringIO()) as stderr,
                ):
                    (Path(directory) / "geofeed.csv").write_bytes(SCOPE_FEED)
                    (Path(directory) / "geofeed-policy.json").write_bytes(POLICY)
                    status = live_checks._check(
                        "audit", REVISION, output, live_checks._Cancellation(), run=BINDING
                    )
                    self.assertEqual(status, expected)
                    self.assertEqual(stdout.getvalue(), stamped + "\n" if expected == 0 else "")
                    self.assertEqual(
                        stderr.getvalue(),
                        "" if expected == 0 else "ERROR: audit returned no valid report\n",
                    )
                    if expected == 0:
                        self.assertEqual(output.read_text(encoding="ascii"), f"audit={stamped}\n")
                    else:
                        self.assertFalse(output.exists())

    def test_adapter_requires_a_forward_clock_window_for_observed_routing(self) -> None:
        raw = encode(wire_document("audit", observations=OBSERVED))
        self.assertEqual(validate_report(raw, "audit", REVISION), "pass")
        frame = child_output(raw)
        skew = timedelta(seconds=2)
        for window, valid in (
            (None, False),
            (EvaluationWindow(EVALUATED + TICK, EVALUATED - TICK), False),
            (EvaluationWindow(EVALUATED + skew, EVALUATED + 2 * skew), True),
            (EvaluationWindow(EVALUATED + skew + TICK, EVALUATED + 2 * skew), False),
            (EvaluationWindow(EVALUATED - 2 * skew, EVALUATED - skew), True),
            (EvaluationWindow(EVALUATED - 2 * skew, EVALUATED - skew - TICK), False),
        ):
            with self.subTest(window=window):
                if valid:
                    self.assertEqual(
                        live_checks._validated_report(
                            frame,
                            "audit",
                            REVISION,
                            0,
                            obligations=OBLIGATIONS,
                            audit_window=window,
                        ).line,
                        raw,
                    )
                else:
                    with self.assertRaises(ValueError):
                        live_checks._validated_report(
                            frame,
                            "audit",
                            REVISION,
                            0,
                            obligations=OBLIGATIONS,
                            audit_window=window,
                        )
