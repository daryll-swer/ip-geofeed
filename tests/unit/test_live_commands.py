"""Check the live entry point and handoff without contacting providers."""

import io
import os
import socket
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from ip_geofeed import live
from ip_geofeed.authority.discovery import Discovery
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import network
from ip_geofeed.github.ref_channel import CHECK, CURRENT, FD_ENV, FINAL
from ip_geofeed.networking.deadlines import Deadline
from ip_geofeed.networking.transport import Response
from ip_geofeed.publication import verify_publication
from ip_geofeed.results import Check, Finding, Result, RunBinding, decode, encode
from ip_geofeed.runtime import STRICT_FLAGS
from tests.support.fixtures import Timer
from tools import live_checks as adapter

SHA = "a" * 40
BINDING = RunBinding(13, 4)
URL = "https://site.example/hidden"
CLEAN = Result((Check("authority", 9, 9), Check("feeds", 1, 1)))
AUDIT = Result((*CLEAN.checks, Check("rpki", 7, 7)))
INFO_CODE = "plaintext-whois-url-binding"


class LiveTests(unittest.TestCase):
    def test_transport_startup_failure_is_an_incomplete_result(self) -> None:
        with (
            patch.object(live, "require_accepted_inputs"),
            patch.object(live, "Transport", side_effect=OSError("private")),
        ):
            result = live.run("audit", SHA)
        self.assertEqual(result.outcome, "incomplete")
        self.assertEqual(result.findings, (Finding("check-interrupted"),))

    def test_only_one_final_confirmation_remains_at_regular_limit(self) -> None:
        for marker in (CHECK, FINAL):
            reader = Mock()
            guard = adapter._ReferenceSession(reader, current_answers=256)
            left, right = socket.socketpair()
            with left, right:
                left.sendall(marker)
                if marker == FINAL:
                    self.assertTrue(guard.serve(right))
                    self.assertEqual(left.recv(1), CURRENT)
                    left.sendall(FINAL)
                self.assertFalse(guard.serve(right))
                self.assertTrue(guard.rejected)
                self.assertEqual(reader.current.call_count, int(marker == FINAL))

    def test_full_url_sweep_has_independent_final_confirmation(self) -> None:
        timer = Timer(7200)
        reader = Mock(deadline=timer.deadline)
        guard = adapter._ReferenceSession(reader)
        left, right = socket.socketpair()
        with left, right:

            def confirm(budget: Deadline, marker: bytes = CHECK) -> bool:
                budget.remaining()
                left.sendall(marker)
                if not guard.serve(right):
                    raise OSError
                return left.recv(1) == CURRENT

            urls = frozenset(f"https://example.org/{i}" for i in range(4096))
            selection = Discovery(urls, Check("authority", 1, 1))
            transport = Mock()

            def fetch(url: str, budget: Deadline, *, fresh: bool) -> Response:
                timer.sleep(0.1)
                return Response(200, b"match", {}, url)

            transport.get.side_effect = fetch
            result = verify_publication(
                b"match",
                lambda _: selection,
                confirm,
                transport,
                timer.deadline,
                final_currency=lambda budget: confirm(budget, FINAL),
            )
            self.assertEqual(result.outcome, "pass")
            self.assertEqual(result.checks, (selection.check, Check("feeds", 4096, 4096)))
            self.assertEqual(decode(encode(result, "publication", SHA), "publication", SHA), result)
            self.assertTrue(guard.final_accepted)
            self.assertEqual({call.args[0] for call in transport.get.call_args_list}, urls)
            self.assertGreater(reader.current.call_count, 3)
            self.assertLess(reader.current.call_count, 10)

    def test_bad_local_input_never_constructs_transport(self) -> None:
        for mode in ("audit", "publication"):
            for error, outcome in (
                (InputError("invalid-policy"), "failure"),
                (InputError("local-file-unavailable", severity="incomplete"), "incomplete"),
            ):
                with (
                    patch.object(live, "_inputs", side_effect=error),
                    patch.object(live, "Transport") as new,
                ):
                    self.assertEqual(live.run(mode, SHA).outcome, outcome)
                    new.assert_not_called()

    def test_candidate_admission_at_registry_query_limit(self) -> None:
        for count in (1023, 1024, 1025):
            raw = "".join(f"8.9.{i // 256}.{i % 256}/32,,,,\r\n" for i in range(count))
            for mode in ("audit", "publication"):
                with (
                    self.subTest(count=count, mode=mode),
                    patch.object(live, "read_bounded", return_value=raw.encode("ascii")),
                    patch.object(live, "require_accepted_inputs"),
                    patch.object(live, "Transport", side_effect=OSError("private")) as new,
                    redirect_stdout(io.StringIO()) as stream,
                ):
                    self.assertEqual(live.main(mode, ["--revision", SHA]), 2)
                    result = decode(stream.getvalue().strip(), mode, SHA)
                    if count <= 1024:
                        new.assert_called_once_with()
                        self.assertEqual(result.findings, (Finding("check-interrupted"),))
                    else:
                        new.assert_not_called()
                        self.assertEqual(result.checks, ())
                        self.assertEqual(result.findings, (Finding("registry-query-count-limit"),))

    def test_mismatched_accepted_blobs_stop_even_with_missing_sibling(self) -> None:
        for missing, code in (
            ("geofeed.csv", "policy-not-accepted-revision"),
            ("geofeed-policy.json", "candidate-not-accepted-revision"),
        ):

            def blob(
                rev: str, name: str, limit: int, *, allow_empty: bool = True, omitted: str = missing
            ) -> bytes:
                if name == omitted:
                    raise InputError("base-revision-unavailable", severity="incomplete")
                return b"different"

            with (
                patch("ip_geofeed.feed.files._require_commit"),
                patch("ip_geofeed.feed.files._revision_blob", side_effect=blob),
                patch.object(live, "Transport") as new,
            ):
                self.assertEqual(live.run("publication", SHA).findings, (Finding(code),))
                new.assert_not_called()

    def test_command_reads_accepted_bytes_and_requires_current_revision(self) -> None:
        raw = b"8.8.8.0/24,,,,\r\n"
        selection = Discovery(frozenset({URL}), Check("authority", 1, 1))
        for final, expected in ((True, "pass"), (False, "superseded"), (OSError(), "incomplete")):
            with (
                self.subTest(outcome=expected),
                patch.object(live, "read_bounded", return_value=raw) as read,
                patch.object(live, "require_accepted_inputs") as accepted,
                patch.object(live, "_discover", return_value=selection),
                patch.object(live, "Transport") as transport,
                patch.object(live, "current_main", side_effect=[True, True, final]),
                redirect_stdout(io.StringIO()) as stream,
            ):
                transport.return_value.get.return_value = Response(200, raw, {}, URL)
                status = live.main("publication", ["--revision", SHA])
                result = decode(stream.getvalue().strip(), "publication", SHA)
                self.assertEqual((result.outcome, result.exit_status), (expected, status))
                self.assertNotIn(URL, stream.getvalue())
                read.assert_called_once_with(Path("geofeed.csv"))
                accepted.assert_called_once_with(SHA, raw, Path("geofeed-policy.json").read_bytes())

    def test_candidate_row_addition_and_removal_must_match_evaluated_work(self) -> None:
        first = b"8.8.8.0/24,,,,\r\n"
        second = b"2001:4860::/32,,,,\r\n"
        for raw, expected in ((first, 1), (first + second, 2), (second, 1)):
            for reported in (1, 2):
                with (
                    self.subTest(raw=raw, reported=reported),
                    patch.object(live, "read_bounded", return_value=raw),
                    patch.object(live, "require_accepted_inputs"),
                    patch.object(live, "Transport"),
                    patch.object(
                        live,
                        "audit",
                        return_value=Result(
                            (Check("authority", reported, reported), *AUDIT.checks[1:])
                        ),
                    ),
                    redirect_stdout(io.StringIO()) as stream,
                ):
                    status = live.main("audit", ["--revision", SHA])
                    result = decode(stream.getvalue().strip(), "audit", SHA)
                    if reported == expected:
                        self.assertEqual(status, 0)
                        self.assertEqual(result.checks[0], Check("authority", expected, expected))
                    else:
                        self.assertEqual(status, 2)
                        self.assertEqual(result.findings, (Finding("check-interrupted"),))

    def test_invalid_channel_never_falls_back_to_public_api(self) -> None:
        with (
            patch.dict(os.environ, {FD_ENV: "-1"}),
            patch.object(live, "require_accepted_inputs"),
            patch.object(live, "current_main") as api,
        ):
            self.assertEqual(live.run("publication", SHA).outcome, "incomplete")
            api.assert_not_called()

    def test_bounded_channel_and_final_confirmation(self) -> None:
        reader = Mock(deadline=Timer().deadline)
        session = adapter._ReferenceSession(reader)
        line = (encode(CLEAN, "publication", SHA) + "\n").encode()
        left, right = socket.socketpair()
        with left, right:
            for marker in (CHECK, FINAL):
                with self.assertRaises(ValueError):
                    adapter._verified(line, 0, "publication", SHA, session)
                left.sendall(marker)
                self.assertTrue(session.serve(right))
                self.assertEqual(left.recv(1), CURRENT)
            self.assertEqual(adapter._verified(line, 0, "publication", SHA, session), CLEAN)
            left.sendall(b"x")
            self.assertFalse(session.serve(right))
            self.assertEqual(reader.current.call_count, 2)
            with self.assertRaises(ValueError):
                adapter._verified(line, 0, "publication", SHA, session)

    def test_no_child_credentials_or_runner_command_files(self) -> None:
        probe = "import os;print(sorted(k for k in os.environ if k.startswith(('GH','GITHUB'))))"
        with patch.dict(
            os.environ,
            {"GH_REF_TOKEN": "private", "GITHUB_OUTPUT": "private", "GITHUB_TOKEN": "private"},
        ):
            output, status = adapter._capture(
                [sys.executable, *STRICT_FLAGS, "-c", probe], 10, adapter._Cancellation(), None
            )
        self.assertEqual((output, status), (b"[]\n", 0))

    def test_child_cannot_stamp_itself_or_hide_exit(self) -> None:
        for run, exit_code in ((BINDING, 0), (None, 1)):
            line = (encode(AUDIT, "audit", SHA, run) + "\n").encode()
            with self.assertRaises(ValueError):
                adapter._verified(line, exit_code, "audit", SHA, None)


class ResultTests(unittest.TestCase):
    def test_missing_scopes_and_contradictions(self) -> None:
        clean = encode(AUDIT, "audit", SHA, BINDING)
        self.assertEqual(decode(clean, "audit", SHA, BINDING), AUDIT)
        for bad in (
            clean.replace('"version":1', '"version":4'),
            clean.replace('"version":1', '"version":1,"version":1'),
            clean.replace("[13,4]", "[13,3]"),
            clean.replace("9,9", "9,8"),
            clean.replace("7,7", "7,true"),
            clean.replace("7,7", "0,0"),
            clean.replace("7,7", "6,7"),
            clean.replace("rpki", "feeds"),
            clean.replace("true", "false"),
            clean.replace("[]", '[["private",null]]'),
            clean + " " * 33000,
            *(
                encode(Result(AUDIT.checks[:i] + AUDIT.checks[i + 1 :]), "audit", SHA, BINDING)
                for i in range(3)
            ),
        ):
            with self.assertRaises(ValueError):
                decode(bad, "audit", SHA, BINDING)

    def test_one_lookup_does_not_support_two_disputed_causes(self) -> None:
        unrelated = Finding("rpki-invalid-length", network("9.9.9.0/24"))
        stops = (
            Finding("authority-unavailable", network("8.8.8.0/24")),
            Finding("authority-unavailable"),
        )
        for pair in (stops, stops[::-1]):
            result = Result((Check("authority", 9, 8), *AUDIT.checks[1:]), (*pair, unrelated))
            got = decode(encode(result, "audit", SHA), "audit", SHA)
            self.assertEqual(got.outcome, "incomplete")
            self.assertEqual(got.findings, (unrelated, Finding("diagnosis-disputed")))

    def test_all_work_scopes_have_inclusive_wire_limits(self) -> None:
        for index, (name, cap) in enumerate(
            (("authority", 1024), ("feeds", 4096), ("rpki", 30000))
        ):
            for count in (cap - 1, cap, cap + 1):
                with self.subTest(name=name, count=count):
                    checks = list(AUDIT.checks)
                    checks[index] = Check(name, count, count)
                    result = Result(tuple(checks))
                    line = encode(result, "audit", SHA, BINDING)
                    if count <= cap:
                        self.assertEqual(decode(line, "audit", SHA, BINDING), result)
                    else:
                        with self.assertRaisesRegex(ValueError, "^invalid scope$"):
                            decode(line, "audit", SHA, BINDING)

    def public(self, *findings: Finding) -> Result:
        line = encode(Result(AUDIT.checks, findings), "audit", SHA)
        self.assertLessEqual(len(line), 32768)
        return decode(line, "audit", SHA)

    def test_info_only_overflow_does_not_change_a_clean_outcome(self) -> None:
        info = tuple(Finding(INFO_CODE, network(f"8.8.{i // 256}.{i % 256}")) for i in range(1024))
        for count in (99, 100, 101, 1024):
            with self.subTest(count=count):
                result = self.public(*info[:count])
                self.assertEqual((result.outcome, result.exit_status), ("pass", 0))
                self.assertEqual(
                    result.findings, info[:count] if count <= 100 else (Finding(INFO_CODE),)
                )

    def test_redaction_and_deduplication_precede_overflow(self) -> None:
        info = tuple(Finding(INFO_CODE, network(f"8.8.8.{i}")) for i in range(99))
        private = tuple(Finding(INFO_CODE, network(f"10.0.0.{i}")) for i in range(5))
        self.assertEqual(self.public(*private, *info, *info).findings, (Finding(INFO_CODE), *info))

    def test_overflow_roundtrip_preserves_dispute_redaction_and_both_info_codes(self) -> None:
        checks = (Check("authority", 1024, 1023), *AUDIT.checks[1:])
        public, private = network("8.8.8.8"), network("10.0.0.1")
        info = tuple(Finding(INFO_CODE, network(f"8.8.9.{i}")) for i in range(101))
        result = Result(
            checks,
            (
                Finding("authority-unavailable", public),
                Finding("owned-reference-undiscoverable", private),
                Finding(INFO_CODE, private),
                Finding("lease-supported-by-apnic-irr", public),
                *info,
                Finding("authority-unavailable"),
                Finding("rpki-invalid-length", public),
            ),
        )
        line = encode(result, "audit", SHA, BINDING)
        expected = (
            Finding("owned-reference-undiscoverable"),
            Finding("rpki-invalid-length", public),
            Finding("diagnosis-disputed"),
            Finding(INFO_CODE),
            Finding("lease-supported-by-apnic-irr"),
        )
        self.assertNotIn("10.0.0.1", line)
        decoded = decode(line, "audit", SHA, BINDING)
        self.assertEqual(decoded, Result(checks, expected))
        self.assertEqual(decoded.exit_status, 2)

    def test_info_uses_only_space_left_after_actionable_findings(self) -> None:
        info = (
            Finding(INFO_CODE, network("8.8.8.8")),
            Finding("lease-supported-by-apnic-irr", network("8.8.8.8")),
            Finding(INFO_CODE, network("8.8.8.9")),
        )
        warnings = tuple(
            Finding("owned-reference-undiscoverable", network(f"9.9.9.{i}")) for i in range(100)
        )
        failure = Finding("rpki-invalid-asn")
        for count in (97, 98, 99, 100):
            with self.subTest(count=count):
                actions = (*warnings[: count - 1], failure)
                result = self.public(*info, *actions)
                self.assertEqual((result.outcome, result.exit_status), ("failure", 1))
                expected = (
                    (*info, *actions)
                    if count == 97
                    else (*actions, *(Finding(f.code) for f in info[: 100 - count]))
                )
                self.assertEqual(result.findings, expected)
        self.assertEqual(self.public(*info, *warnings).outcome, "warning")

    def test_actionable_overflow_retains_each_code_and_marks_incomplete(self) -> None:
        failures = tuple(Finding("rpki-invalid-asn", network(f"8.8.8.{i}")) for i in range(101))
        rare = (
            Finding("rpki-invalid-length", network("8.8.9.0/24")),
            Finding("feed-unavailable"),
            Finding("owned-reference-undiscoverable"),
        )
        for bulk in (failures[:98], failures):
            with self.subTest(count=len(bulk)):
                result = self.public(Finding(INFO_CODE), rare[1], *bulk, rare[0], rare[2])
                self.assertEqual((result.outcome, result.exit_status), ("incomplete", 2))
                self.assertEqual(result.findings, (*bulk[:96], *rare, Finding("detail-limit")))
