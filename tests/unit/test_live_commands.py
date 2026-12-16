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
        selection = Discovery(frozenset({URL}), Check("authority", 9, 9))
        raw = Path("geofeed.csv").read_bytes()
        for final, expected in ((True, "pass"), (False, "superseded"), (OSError(), "incomplete")):
            with (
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
                accepted.assert_called_once_with(SHA, raw, Path("geofeed-policy.json").read_bytes())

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

    def test_reporting_limit_cannot_hide_failure_or_create_pass(self) -> None:
        findings = tuple(
            Finding("authority-unavailable", network(f"8.8.{i}.0/24")) for i in range(110)
        )
        fail = Finding("rpki-invalid-asn", network("9.9.9.0/24"))
        result = Result(AUDIT.checks, (*findings, fail))
        line = encode(result, "audit", SHA)
        got = decode(line, "audit", SHA)
        self.assertIn(fail, got.findings)
        self.assertEqual(got.outcome, "incomplete")
        self.assertLessEqual(len(line), 32768)
