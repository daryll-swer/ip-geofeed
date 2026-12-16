import io
import json
import os
import socket
import unittest
from collections.abc import Callable
from contextlib import redirect_stderr
from dataclasses import replace
from unittest.mock import Mock, patch

from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.routing import Observation
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import Report, ReportMode
from ip_geofeed.evidence import encoding
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.receipts import MAX_PARTITIONS, Receipts, encode_receipts
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.geofeed.parser import Feed
from ip_geofeed.github.ref_channel import END_ENV, FD_ENV, MainRefChecks, inherited_main_ref
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response
from ip_geofeed.operations.publication import main
from tests.support.audit import MANAGED, NO_POLICY, fake_evidence, reg
from tests.support.fixtures import (
    OBSERVATION_TIME,
    Timer,
    complete_work,
    stale_currency,
)


class AuthorityCommandTests(unittest.TestCase):
    command = "ip_geofeed.operations.publication"
    revision = "a" * 40
    raw = b"8.8.8.0/24,US,,,\r\n"
    policy_raw = b'{"version":1,"delegations":[],"https_ports":[]}'

    def test_missing_csv_does_not_hide_malformed_working_policy(self) -> None:
        with (
            patch(f"{self.command}.read_policy", return_value=b"{}"),
            patch(f"{self.command}.read_bounded", side_effect=FileNotFoundError()),
            patch("ip_geofeed.geofeed.files._require_commit"),
            patch("ip_geofeed.geofeed.files._revision_blob", return_value=b"{}"),
            patch(f"{self.command}.Transport") as transport,
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("publication", ["--revision", self.revision]), 1)
            document = json.loads(output.call_args.args[0])
            self.assertEqual(document["findings"][0]["code"], "invalid-policy")
            self.assertEqual(document["stages"]["authority"]["reason"], "invalid-input")
            transport.assert_not_called()

    def test_unreadable_working_sibling_cannot_hide_a_proven_revision_mismatch(self) -> None:
        for missing_feed, drift in ((True, True), (False, True), (True, False), (False, False)):
            with (
                self.subTest(missing_feed=missing_feed, drift=drift),
                patch(f"{self.command}.read_policy", return_value=self.policy_raw) as policy,
                patch(f"{self.command}.read_bounded", return_value=self.raw) as feed,
                patch("ip_geofeed.geofeed.files._require_commit"),
                patch("ip_geofeed.geofeed.files._revision_blob") as blob,
                patch(f"{self.command}.Transport") as transport,
                patch("builtins.print") as output,
            ):
                if missing_feed:
                    feed.side_effect = FileNotFoundError()
                    accepted = self.policy_raw
                    mismatch = "policy-not-accepted-revision"
                else:
                    policy.side_effect = InputError("policy-unavailable", severity="incomplete")
                    accepted = self.raw
                    mismatch = "candidate-not-accepted-revision"
                blob.return_value = accepted + b" " if drift else accepted
                self.assertEqual(
                    main("publication", ["--revision", self.revision]), 1 if drift else 2
                )
                document = json.loads(output.call_args.args[0])
                if drift:
                    self.assertEqual(document["findings"][0]["code"], mismatch)
                self.assertEqual(
                    document["stages"]["authority"]["reason"],
                    "invalid-input" if drift else "unreadable-input",
                )
                transport.assert_not_called()

    def test_live_commands_emit_one_final_line_with_actual_private_receipts(self) -> None:
        cases: tuple[tuple[ReportMode, int, bool], ...] = (
            ("audit", 200, False),
            ("audit", 404, False),
            ("audit", 404, True),
            ("publication", 200, False),
            ("publication", 404, False),
        )
        for mode, http, malformed in cases:
            with self.subTest(mode=mode, http=http, malformed=malformed):
                source = fake_evidence()
                item = reg("8.8.8.0/24", (MANAGED,))
                source.ranges.return_value = ([item], item)
                source.transport.get.return_value = Response(http, self.raw, {}, MANAGED)
                route = network("11.0.0.0/24")
                evidence = ObservationEvidence(OBSERVATION_TIME, OBSERVATION_TIME, 1, 1, 1, 1)
                source.observations.return_value = Observation((route,), evidence)
                if malformed:
                    source.observations.return_value = Mock(
                        prefixes=(route,),
                        evidence=ObservationEvidence(
                            OBSERVATION_TIME, OBSERVATION_TIME, 1, 1, 0, 0
                        ),
                    )
                source.rpki.return_value = "valid"
                with (
                    patch(f"{self.command}.Clock", return_value=Timer().clock),
                    patch(f"{self.command}.read_bounded", return_value=self.raw),
                    patch(f"{self.command}.load_policy", return_value=NO_POLICY),
                    patch(f"{self.command}.read_policy", return_value=self.policy_raw),
                    patch(f"{self.command}.require_accepted_inputs"),
                    patch(f"{self.command}.Transport", return_value=source.transport),
                    patch(f"{self.command}.Evidence", return_value=source),
                    patch(f"{self.command}.current_main", return_value=True),
                    patch("builtins.print") as output,
                ):
                    status = main(mode, ["--revision", self.revision])
                output.assert_called_once()
                (line,) = output.call_args.args
                report = decode_report(line, mode, self.revision)
                self.assertIsNotNone(report.receipts)
                expected = "incomplete" if malformed else "pass" if http == 200 else "failure"
                self.assertEqual(report.outcome, expected)
                self.assertEqual(status, {"pass": 0, "failure": 1, "incomplete": 2}[expected])
                if malformed:
                    self.assertIsNone(report.observations)
                    self.assertLessEqual(
                        {"malformed-bgp-observation", "feed-http-status"},
                        {finding.code for finding in report.findings},
                    )
                elif mode == "audit":
                    self.assertEqual(report.observations, evidence)

    def test_receipt_encoding_failure_emits_one_incomplete_cli_line(self) -> None:
        source = fake_evidence()
        item = reg("8.8.8.0/24", (MANAGED,))
        source.ranges.return_value = ([item], item)
        source.transport.get.return_value = Response(200, self.raw, {}, MANAGED)
        encode = encode_receipts
        for invalid in (False, True):

            def encode_boundary(
                receipts: Receipts, *, corrupt: bool = invalid
            ) -> dict[str, object]:
                (row,) = receipts.selections
                self.assertEqual(row.partition, 0)
                if corrupt:
                    receipts = replace(
                        receipts, selections=(replace(row, partition=MAX_PARTITIONS),)
                    )
                return encode(receipts)

            with (
                self.subTest(invalid=invalid),
                patch(f"{self.command}.Clock", return_value=Timer().clock),
                patch(f"{self.command}.read_bounded", return_value=self.raw),
                patch(f"{self.command}.read_policy", return_value=self.policy_raw),
                patch(f"{self.command}.require_accepted_inputs"),
                patch(f"{self.command}.Transport", return_value=source.transport),
                patch(f"{self.command}.Evidence", return_value=source),
                patch(f"{self.command}.current_main", return_value=True),
                patch.object(encoding, "encode_receipts", side_effect=encode_boundary) as encoder,
                patch("builtins.print") as output,
            ):
                self.assertEqual(
                    main("publication", ["--revision", self.revision]), 2 if invalid else 0
                )
            encoder.assert_called_once()
            output.assert_called_once()
            (line,) = output.call_args.args
            self.assertNotIn("\n", line)
            result = decode_report(line, "publication", self.revision)
            self.assertEqual(result.outcome, "incomplete" if invalid else "pass")
            self.assertEqual(result.receipts is None, invalid)
            self.assertEqual(
                any(f.code == "receipt-evidence-unavailable" for f in result.findings), invalid
            )

    def test_inadmissible_candidates_never_construct_live_transport(self) -> None:
        raw = b"".join(f"11.0.{i // 256}.{i % 256}/32,,,,\r\n".encode("ascii") for i in range(1024))
        for delegations, status, code in (
            (("11.0.0.0/32",), 1, "candidate-delegation-conflict"),
            (("11.0.0.0/31",), 2, "candidate-scope-limit"),
        ):
            policy = Policy(tuple(map(network, delegations)), frozenset())
            policy_raw = json.dumps(
                {"version": 1, "delegations": delegations, "https_ports": []}
            ).encode("ascii")
            modes: tuple[ReportMode, ...] = ("audit", "publication")
            for mode in modes:
                with (
                    self.subTest(mode=mode, code=code),
                    patch(f"{self.command}.load_policy", return_value=policy),
                    patch(f"{self.command}.read_policy", return_value=policy_raw),
                    patch(f"{self.command}.read_bounded", return_value=raw),
                    patch(f"{self.command}.require_accepted_inputs"),
                    patch(
                        f"{self.command}.Transport",
                        side_effect=AssertionError("live transport reached"),
                    ) as transport,
                    patch("builtins.print") as output,
                ):
                    self.assertEqual(main(mode, ["--revision", self.revision]), status)
                    transport.assert_not_called()
                    report = json.loads(output.call_args.args[0])
                    self.assertEqual([finding["code"] for finding in report["findings"]], [code])

    def test_admitted_aggregate_still_requires_independent_registry_evidence(self) -> None:
        child = network("8.8.8.0/25")
        policy_raw = b'{"version":1,"delegations":["8.8.8.0/25"],"https_ports":[]}'
        modes: tuple[ReportMode, ...] = ("audit", "publication")
        for mode in modes:
            with (
                self.subTest(mode=mode),
                patch(f"{self.command}.load_policy", return_value=Policy((child,), frozenset())),
                patch(f"{self.command}.read_policy", return_value=policy_raw),
                patch(f"{self.command}.read_bounded", return_value=self.raw),
                patch(f"{self.command}.require_accepted_inputs"),
                patch(f"{self.command}.Transport"),
                patch(f"{self.command}.current_main", return_value=True),
                patch(f"{self.command}.Evidence") as evidence,
                patch("builtins.print") as output,
            ):
                evidence.return_value.observations.side_effect = FetchError("http-timeout")
                evidence.return_value.as_registrant.side_effect = FetchError("http-timeout")
                self.assertEqual(main(mode, ["--revision", self.revision]), 2)
            evidence.return_value.as_registrant.assert_called_once()
            raw = output.call_args.args[0]
            self.assertEqual(validate_report(raw, mode, self.revision), "incomplete")
            report = json.loads(raw)
            self.assertEqual(report["stages"]["input"]["state"], "complete")
            self.assertEqual(
                report["stages"]["authority"]["work"],
                {"expected": 2, "attempted": 0, "evaluated": 0},
            )
            self.assertIn(
                {"stage": "authority", "severity": "incomplete", "code": "http-timeout"},
                report["findings"],
            )

    def test_positive_bgp_without_rpki_exits_incomplete_despite_unrelated_warning(self) -> None:
        def interrupted_audit(
            _feed: Feed, _policy: Policy, _evidence: Evidence, _deadline: Deadline, report: Report
        ) -> None:
            report.record_observation(
                ObservationEvidence(OBSERVATION_TIME, OBSERVATION_TIME, 1, 1, 1, 1),
                (network("11.0.0.0/24"),),
            )
            complete_work(report, "bgp")
            report.add("input", "warning", "input-warning")

        with (
            patch(f"{self.command}.load_policy", return_value=NO_POLICY),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(f"{self.command}.Transport"),
            patch(f"{self.command}.audit", side_effect=interrupted_audit),
            patch("builtins.print") as output,
        ):
            status = main("audit", ["--revision", self.revision])
        self.assertEqual(status, 2)
        raw = output.call_args.args[0]
        document = json.loads(raw)
        self.assertEqual(document["version"], 4)
        self.assertEqual(document["stages"]["rpki"]["state"], "incomplete")
        self.assertIn(
            {"stage": "input", "severity": "warning", "code": "input-warning"}, document["findings"]
        )
        self.assertEqual(validate_report(raw, "audit", self.revision), "incomplete")

    def test_audit_defaults_and_report_contract(self) -> None:
        with (
            patch(f"{self.command}.load_policy", return_value=NO_POLICY),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(f"{self.command}.Transport"),
            patch(f"{self.command}.audit") as audit_call,
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("audit", []), 2)
        self.assertEqual(audit_call.call_args.args[2].asn, 149794)
        document = json.loads(output.call_args.args[0])
        self.assertEqual(
            (document["version"], document["mode"], document["outcome"]), (4, "audit", "incomplete")
        )
        self.assertEqual(document["stages"]["input"]["state"], "complete")

    def test_publication_defaults_and_forwards_superseded_outcome(self) -> None:
        def verify(
            raw: bytes,
            _: object,
            current: Callable[[Deadline], bool],
            transport: object,
            deadline: Deadline,
            report: Report,
            *,
            final_currency: Callable[[Deadline], bool] | None,
            checkpoints: MainRefChecks | None,
        ) -> None:
            self.assertEqual(raw, self.raw)
            self.assertIs(transport, client.return_value)
            self.assertFalse(current(deadline))
            self.assertIsNone(final_currency)
            self.assertIsNone(checkpoints)
            stale_currency(report)

        with (
            patch(f"{self.command}.read_policy", return_value=self.policy_raw),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(f"{self.command}.require_accepted_inputs") as accepted,
            patch(f"{self.command}.Transport") as client,
            patch(f"{self.command}.current_main", return_value=False) as currency,
            patch(f"{self.command}.verify_publication", side_effect=verify),
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("publication", ["--revision", self.revision]), 3)
        accepted.assert_called_once_with(self.revision, self.raw, self.policy_raw)
        self.assertEqual(
            currency.call_args.args[:3],
            (client.return_value, "daryll-swer/ip-geofeed", self.revision),
        )
        document = json.loads(output.call_args.args[0])
        self.assertEqual((document["mode"], document["outcome"]), ("publication", "superseded"))

    def test_broken_ci_channel_does_not_fall_back_to_anonymous_currency(self) -> None:
        for env in ({FD_ENV: "-1"}, {END_ENV: "nan"}, {FD_ENV: "2", END_ENV: "100"}):
            with (
                self.subTest(env=env),
                patch.dict(os.environ, env, clear=True),
                patch(f"{self.command}.read_policy", return_value=self.policy_raw),
                patch(f"{self.command}.read_bounded", return_value=self.raw),
                patch(f"{self.command}.require_accepted_inputs"),
                patch(f"{self.command}.Transport"),
                patch(f"{self.command}.current_main") as anonymous,
                patch(f"{self.command}._discover_publication") as discovery,
                patch("builtins.print") as output,
            ):
                status = main("publication", ["--revision", self.revision])
            anonymous.assert_not_called()
            discovery.assert_not_called()
            self.assertEqual(status, 2)
            raw = output.call_args.args[0]
            self.assertEqual(validate_report(raw, "publication", self.revision), "incomplete")
            self.assertIn("main-reference-ipc-unavailable", raw)

    def test_inherited_connector_bounds_and_consumes_private_environment(self) -> None:
        for reply, expected in (
            (b"+", True),
            (b"-", False),
            (b"+other", None),
            (b"!", None),
            (b"", None),
        ):
            with self.subTest(reply=reply):
                original, parent = socket.socketpair()
                with original, parent:
                    fd = os.dup(original.fileno())
                    if reply:
                        parent.sendall(reply)
                    parent.shutdown(socket.SHUT_WR)
                    timer = Timer(100)
                    with (
                        patch.dict(os.environ, {FD_ENV: str(fd), END_ENV: "55"}, clear=True),
                        inherited_main_ref(timer.deadline) as (budget, reference),
                    ):
                        self.assertIsNotNone(reference)
                        assert reference is not None
                        self.assertEqual(budget.end, 55)
                        self.assertNotIn(FD_ENV, os.environ)
                        self.assertNotIn(END_ENV, os.environ)
                        self.assertFalse(os.get_inheritable(fd))
                        if expected is None:
                            with self.assertRaisesRegex(
                                FetchError, "main-reference-(ipc-)?unavailable"
                            ):
                                reference.final(budget)
                        else:
                            self.assertIs(reference.final(budget), expected)
                        self.assertEqual(parent.recv(2), b"F")
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_publication_rejects_missing_revision_and_old_mode_option(self) -> None:
        cases: tuple[tuple[ReportMode, list[str]], ...] = (
            ("publication", []),
            ("audit", ["--mode", "audit"]),
            ("audit", ["--json-report=report.json"]),
            ("publication", ["--revision", self.revision, "--json-rep=report.json"]),
        )
        for mode, argv in cases:
            with (
                self.subTest(mode=mode, argv=argv),
                redirect_stderr(io.StringIO()),
                patch(f"{self.command}.Transport") as client,
                patch("builtins.print") as output,
                self.assertRaises(SystemExit) as exit_status,
            ):
                main(mode, argv)
            self.assertEqual(exit_status.exception.code, 2)
            client.assert_not_called()
            output.assert_not_called()

    def test_typed_input_errors_stop_before_creating_transport(self) -> None:
        for error in (
            InputError("policy-unavailable", severity="incomplete"),
            InputError("invalid-policy"),
            InputError("synthetic-limit"),
        ):
            with (
                self.subTest(error=error),
                patch(f"{self.command}.load_policy", side_effect=error),
                patch(f"{self.command}.Transport") as client,
                patch("builtins.print") as output,
            ):
                self.assertEqual(main("audit", []), {"failure": 1, "incomplete": 2}[error.severity])
            client.assert_not_called()
            output.assert_called_once()
            document = json.loads(output.call_args.args[0])
            self.assertEqual(document["outcome"], error.severity)
            self.assertEqual(
                document["findings"],
                [{"stage": "input", "severity": error.severity, "code": error.code}],
            )

    def test_unavailable_accepted_blob_is_incomplete_before_transport(self) -> None:
        with (
            patch(f"{self.command}.read_policy", return_value=self.policy_raw),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(
                f"{self.command}.require_accepted_inputs",
                side_effect=InputError("accepted-feed-unavailable", severity="incomplete"),
            ),
            patch(f"{self.command}.Transport") as client,
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("publication", ["--revision", self.revision]), 2)
        client.assert_not_called()
        output.assert_called_once()
        document = json.loads(output.call_args.args[0])
        self.assertEqual(document["outcome"], "incomplete")
        self.assertEqual(document["stages"]["currency"]["reason"], "unreadable-input")

    def test_publication_byte_mismatch_fails_locally_before_transport(self) -> None:
        with (
            patch(f"{self.command}.read_policy", return_value=self.policy_raw),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(
                f"{self.command}.require_accepted_inputs",
                side_effect=InputError("candidate-not-accepted-revision"),
            ),
            patch(f"{self.command}.Transport") as client,
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("publication", ["--revision", self.revision]), 1)
        client.assert_not_called()
        document = json.loads(output.call_args.args[0])
        self.assertEqual(document["stages"]["input"]["state"], "complete")
        self.assertEqual(document["findings"][0]["code"], "candidate-not-accepted-revision")
