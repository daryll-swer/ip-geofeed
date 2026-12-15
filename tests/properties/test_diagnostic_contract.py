"""Compare the finite reference vocabulary with real receiver checks."""

import unittest
from itertools import combinations_with_replacement, product
from typing import cast, get_args

from ip_geofeed.authority.routing import Observation
from ip_geofeed.domain.execution import (
    Disposition,
    Execution,
    ReportStage,
    StageReason,
    StageState,
    Work,
)
from ip_geofeed.domain.findings import SEVERITY, Finding, ReportOutcome, ReportSeverity
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import REPORT_EXIT, STAGES, Report
from ip_geofeed.evidence.decoding import _execution
from ip_geofeed.evidence.execution_checks import check_findings
from ip_geofeed.evidence.finding_contracts import recognised_finding_progress
from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.operations.audit import _audit_observations, _audit_rpki
from tests.reference import diagnostics as spec
from tests.reference.execution import Mode, Severity
from tests.support.audit import fake_evidence
from tests.support.fixtures import OBSERVATION_TIME, Timer

_COUNTS = (
    (None, 0, 0),
    *(
        (expected, attempted, evaluated)
        for evaluated, attempted, expected in combinations_with_replacement(range(3), 3)
    ),
)


def finding_context(
    mode: Mode, stage: ReportStage, severity: Severity, code: str
) -> dict[ReportStage, Execution]:
    """Supply one neutral context in which to test a claimed identity."""
    ready = Execution(StageState.COMPLETE, None, Work(1, 1, 1))
    stages = {cast("ReportStage", name): ready for name in spec.STAGES[mode]}
    if severity == "incomplete":
        attempted = 0 if code == "rpki-evidence-missing" else 1
        stages[stage] = Execution(
            StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(1, attempted, 0)
        )
    elif severity == "superseded":
        stages[stage] = Execution(StageState.SUPERSEDED, StageReason.STALE_REVISION, Work(1, 1, 1))
    elif code == "no-managed-publications" and stage == "publication":
        stages[stage] = Execution(StageState.SKIPPED, StageReason.NO_MANAGED_URLS, Work(0, 0, 0))
    if stage == "input" and severity in {"incomplete", "failure"}:
        reason = (
            StageReason.INVALID_INPUT if severity == "failure" else StageReason.UNREADABLE_INPUT
        )
        for downstream in stages.keys() - {"input"}:
            stages[downstream] = Execution(StageState.SKIPPED, reason, Work(None, 0, 0))
    return stages


class DiagnosticContractTests(unittest.TestCase):
    def test_wire_work_vocabulary_has_no_unreviewed_states_or_exits(self) -> None:
        self.assertEqual(STAGES, spec.STAGES)
        self.assertEqual(REPORT_EXIT, spec.EXIT)
        self.assertEqual(set(get_args(ReportOutcome.__value__)), spec.EXIT.keys())
        self.assertEqual(set(get_args(ReportSeverity.__value__)), set(spec.SEVERITIES))
        self.assertEqual(SEVERITY, spec.SEVERITY_RANK)
        self.assertEqual({member.value for member in StageState}, spec.STATES)
        self.assertEqual({member.value for member in StageReason}, spec.WORK_REASONS | spec.SKIPS)
        self.assertEqual({member.name: int(member) for member in Disposition}, spec.DISPOSITIONS)

    def test_rpki_producer_records_each_result_for_the_attempted_route(self) -> None:
        route = network("11.0.0.0/24")
        time = OBSERVATION_TIME
        for answer, codes in spec.RPKI_CODES.items():
            source = fake_evidence()
            source.rpki.return_value = answer
            deadline = Timer().deadline
            report = Report("audit")
            report.record_observation(ObservationEvidence(time, time, 1, 1, 1, 1), (route,))
            with self.subTest(answer=answer):
                _audit_rpki((route, route), source, deadline, report)
                source.rpki.assert_called_once_with(route, deadline)
                draft = report.snapshot()
                self.assertEqual(report.execution("rpki").work, Work(1, 1, 1))
                self.assertEqual(
                    draft.source.rpki.results,
                    ((route, Disposition.FAILURE if codes else Disposition.COMPLETE),),
                )
                self.assertCountEqual(
                    draft.findings,
                    [Finding("rpki", "failure", code, str(route)) for code in codes],
                )

    def test_routing_skip_reasons_distinguish_an_empty_snapshot_from_unavailable_evidence(
        self,
    ) -> None:
        route = network("11.0.0.0/24")
        time = OBSERVATION_TIME
        for case, expected, reason, code in (
            ("unavailable", None, "bgp-unavailable", "dns-timeout"),
            ("empty", (), "no-observed-routes", "no-observed-origin-routes"),
            ("observed", (route,), "work-incomplete", "rpki-evidence-missing"),
        ):
            source = fake_evidence()
            matched = int(case == "observed")
            source.observations.return_value = Observation(
                (route,) if matched else (),
                ObservationEvidence(time, time, 1, 1, matched, matched),
            )
            if case == "unavailable":
                source.observations.side_effect = FetchError("dns-timeout")
            report = Report("audit")
            with self.subTest(case=case):
                self.assertEqual(_audit_observations(source, Timer().deadline, report), expected)
                execution = report.execution("rpki")
                self.assertEqual(execution.reason, reason)
                self.assertEqual(execution.state, "incomplete" if case == "observed" else "skipped")
                self.assertEqual(
                    execution.work, Work(1 if matched else 0 if case == "empty" else None, 0, 0)
                )
                self.assertEqual(
                    [row.code for row in report.snapshot().findings], [code] if code else []
                )

    def test_each_recognised_identity_has_positive_and_negative_receiver_cases(self) -> None:
        for code, placements in spec.rules().items():
            accepted = rejected = False
            for mode, stages in spec.STAGES.items():
                for name, severity, labelled in product(stages, spec.SEVERITIES, (False, True)):
                    stage = cast("ReportStage", name)
                    work = finding_context(mode, stage, severity, code)
                    findings: dict[ReportStage, list[Finding]] = {s: [] for s in work}
                    findings[stage].append(
                        Finding(stage, severity, code, "8.8.8.0/24" if labelled else None)
                    )
                    expected = spec.allowed(placements, mode, stage, severity, labelled)
                    try:
                        check_findings(mode, work, findings)
                    except ValueError:
                        actual = False
                    else:
                        actual = True
                    key = mode, stage, severity, labelled
                    with self.subTest(code=code, identity=key):
                        self.assertEqual(actual, expected)
                    accepted |= actual
                    rejected |= not actual
            self.assertTrue(accepted, code)
            self.assertTrue(rejected, code)

    def test_recognised_work_prerequisites_against_finite_counts(self) -> None:
        for code, placements in spec.rules().items():
            for rule, labelled, counts in product(placements, (False, True), _COUNTS):
                if labelled and rule.subject == "none":
                    continue
                expected, attempted, evaluated = counts
                finding = Finding(
                    cast("ReportStage", rule.stage),
                    rule.severity,
                    code,
                    "8.8.8.0/24" if labelled else None,
                )
                with self.subTest(code=code, stage=rule.stage, labelled=labelled, counts=counts):
                    self.assertEqual(
                        recognised_finding_progress(finding, Work(expected, attempted, evaluated)),
                        spec.progress(rule.stage, code, labelled, expected, attempted, evaluated),
                    )

    def test_special_findings_require_their_own_work_and_skip_state(self) -> None:
        scenarios: dict[
            tuple[Mode, ReportStage, Severity, str],
            tuple[tuple[StageState, StageReason | None, Work, bool], ...],
        ] = {
            ("audit", "rpki", "incomplete", "rpki-evidence-missing"): (
                (StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(2, 0, 0), True),
                (StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(2, 1, 0), False),
                (StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(2, 2, 0), False),
                (StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, Work(None, 0, 0), False),
                (StageState.SKIPPED, StageReason.NO_OBSERVED_ROUTES, Work(0, 0, 0), False),
            ),
            ("audit", "rpki", "incomplete", "rpki-finding-contradiction"): (
                (StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(2, 0, 0), False),
                (StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(2, 1, 0), True),
            ),
            ("publication", "publication", "warning", "no-managed-publications"): (
                (StageState.SKIPPED, StageReason.NO_MANAGED_URLS, Work(0, 0, 0), True),
                (StageState.SKIPPED, StageReason.AUTHORITY_BLOCKED, Work(None, 0, 0), False),
                (StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(1, 1, 0), False),
                (StageState.COMPLETE, None, Work(1, 1, 1), False),
            ),
        }
        for (mode, stage, severity, code), cases in scenarios.items():
            for state, reason, counts, allowed in cases:
                self.assert_finding_work(
                    mode, Finding(stage, severity, code), Execution(state, reason, counts), allowed
                )

    def test_unknown_extension_keeps_generic_placement_and_work_rules(self) -> None:
        codes = ("future-feed-failure", "fetched-future-example", "managed-future-example")
        self.assertTrue(spec.rules().keys().isdisjoint(codes))
        url_stages: tuple[tuple[Mode, ReportStage], ...] = (
            ("audit", "feeds"),
            ("publication", "publication"),
        )
        cases: tuple[tuple[Severity, Execution, bool], ...] = (
            ("failure", Execution(StageState.COMPLETE, None, Work(1, 1, 1)), True),
            ("warning", Execution(StageState.COMPLETE, None, Work(1, 1, 1)), True),
            (
                "failure",
                Execution(StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(1, 1, 0)),
                False,
            ),
            ("info", Execution(StageState.COMPLETE, None, Work(1, 1, 1)), False),
        )
        # A familiar prefix alone does not restrict an unknown code to one URL stage.
        for code, (mode, stage), (severity, execution, allowed) in product(
            codes, url_stages, cases
        ):
            self.assert_finding_work(mode, Finding(stage, severity, code), execution, allowed)

    def assert_finding_work(
        self, mode: Mode, finding: Finding, execution: Execution, allowed: bool
    ) -> None:
        work = finding_context(mode, finding.stage, finding.severity, finding.code)
        work[finding.stage] = execution
        findings: dict[ReportStage, list[Finding]] = {"input": []}
        findings.setdefault(finding.stage, []).append(finding)
        with self.subTest(finding=finding, execution=execution):
            if allowed:
                check_findings(mode, work, findings)
            else:
                with self.assertRaises(ValueError):
                    check_findings(mode, work, findings)

    def test_work_decoder_exhausts_small_stage_reason_and_count_combinations(self) -> None:
        stages = set(spec.STAGES["audit"]) | set(spec.STAGES["publication"])
        reasons: tuple[str | None, ...] = (None, *sorted(spec.WORK_REASONS | spec.SKIPS))
        for name, state, reason, counts in product(
            sorted(stages),
            sorted(spec.STATES),
            reasons,
            (*_COUNTS, (1, 0, 1), (1, 2, 1), (None, 1, 0)),
        ):
            expected, attempted, evaluated = counts
            expected_fit = spec.work_shape(name, state, reason, expected, attempted, evaluated)
            raw = {
                "state": state,
                "reason": reason,
                "work": {"expected": expected, "attempted": attempted, "evaluated": evaluated},
            }
            try:
                _execution(raw, cast("ReportStage", name))
            except ValueError:
                accepted = False
            else:
                accepted = True
            with self.subTest(stage=name, state=state, reason=reason, counts=counts):
                self.assertEqual(accepted, expected_fit)
