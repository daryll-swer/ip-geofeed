"""Exercise the actual child channel, both CI outputs and simulated incident recovery."""

import io
import os
import sys
import tempfile
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from ip_geofeed import live
from ip_geofeed.authority.registration import Registration
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.networking.deadlines import Clock, Deadline
from ip_geofeed.networking.transport import Response
from ip_geofeed.results import Check, Finding, RunBinding, decode
from ip_geofeed.runtime import ROOT, STRICT_FLAGS
from tests.support.fixtures import Timer
from tests.support.issue_api import ISSUE, REPOSITORY, REVISION, PublisherFixture
from tools import live_checks


class HandoffTests(PublisherFixture):
    def job(
        self, mode: live_checks.Mode, *, lost: bool = False, body: bytes | None = None
    ) -> tuple[str, int]:
        # Exercise both orchestrators and real CSV parsing with repository or fixture bytes.
        candidate = (
            nullcontext() if body is None else patch.object(live, "read_bounded", return_value=body)
        )
        if body is None:
            body = (ROOT / "geofeed.csv").read_bytes()
        url = "https://example.org/feed?never-show-this"

        def ranges(prefix: Network, deadline: Deadline) -> tuple[list[Registration], Registration]:
            reg = Registration(Span.of(prefix), "OWNER", (url,))
            # WHOIS has the publication reference; its equal-range RDAP has none.
            return [reg], Registration(reg.span, "OWNER", ())

        def capture(
            command: list[str],
            timeout: float,
            cancel: live_checks._Cancellation,
            session: live_checks._ReferenceSession | None,
        ) -> tuple[bytes, int]:
            self.assertEqual(command[-2:], ["--revision", REVISION])
            with redirect_stdout(io.StringIO()) as line:
                status = live.main(mode, command[-2:])
            if session is not None:
                session.final_accepted = not lost
            return line.getvalue().encode("ascii"), status

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "output"
            env = {
                "GITHUB_ACTIONS": "true",
                "GITHUB_REPOSITORY": REPOSITORY,
                "GITHUB_SHA": REVISION,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_JOB": mode,
                "GITHUB_EVENT_NAME": "schedule",
                "GITHUB_RUN_ID": "10",
                "GITHUB_RUN_ATTEMPT": "2",
                "GITHUB_OUTPUT": str(path),
            }
            if mode == "publication":
                env["GH_REF_TOKEN"] = "synthetic"  # noqa: S105 - offline sentinel only.
            with (
                patch.dict(os.environ, env, clear=True),
                candidate,
                patch.object(live, "Clock", return_value=Timer().clock),
                patch.object(live, "require_accepted_inputs"),
                patch.object(live, "Evidence") as evidence,
                patch.object(live, "Transport") as transport,
                patch.object(
                    live, "current_main", side_effect=[True, True, OSError() if lost else True]
                ),
                patch.object(live_checks, "_capture", side_effect=capture),
                redirect_stdout(io.StringIO()) as logs,
            ):
                source = evidence.return_value
                source.transport = transport.return_value
                source.transport.ports = frozenset()
                source.transport.get.return_value = Response(200, body, {}, url)
                source.ranges.side_effect = ranges
                source.as_registrant.return_value = "OWNER"
                source.observations.return_value.prefixes = (network("8.8.8.0/24"),)
                source.rpki.return_value = "valid"
                status = live_checks.main([mode])
            self.assertNotIn("never-show-this", logs.getvalue())
            return path.read_text(encoding="ascii").strip().removeprefix("result="), status

    def test_one_current_pair_closes_and_lost_confirmation_reopens(self) -> None:
        state = self.serve_issue(ISSUE)
        self.audit, a = self.job("audit")
        self.publication, p = self.job("publication")
        self.assertEqual((a, p), (0, 0))
        self.assertEqual(self.reconcile(), "closed")
        self.publication, p = self.job("publication", lost=True)
        self.assertEqual(p, 2)
        result = decode(self.publication, "publication", REVISION, RunBinding(10, 2))
        self.assertIn(Check("feeds", 1, 0), result.checks)
        self.assertEqual(self.reconcile("success", "failure"), "reopened")
        self.assertEqual(state["state"], "open")
        self.assertNotIn("never-show-this", str(state))

    def test_two_clean_jobs_with_compacted_info_close_the_issue(self) -> None:
        self.serve_issue(ISSUE)
        body = "".join(f"8.8.{i // 256}.{i % 256}/32,,,,\r\n" for i in range(1024)).encode("ascii")
        self.audit, a = self.job("audit", body=body)
        self.publication, p = self.job("publication", body=body)
        self.assertEqual((a, p), (0, 0))
        for mode, raw in (("audit", self.audit), ("publication", self.publication)):
            result = decode(raw, mode, REVISION, RunBinding(10, 2))
            self.assertEqual(
                result.checks[:2], (Check("authority", 1024, 1024), Check("feeds", 1, 1))
            )
            self.assertEqual(result.findings, (Finding("plaintext-whois-url-binding"),))
        self.assertEqual(self.reconcile(), "closed")

    def test_real_child_ref_queries_cannot_read_credentials(self) -> None:
        reader = Mock(deadline=self.timer.deadline)
        guardian = live_checks._ReferenceSession(reader)
        probe = """import os, sys
sys.path.insert(0, 'src')
from ip_geofeed.github.ref_channel import inherited_main_ref
from ip_geofeed.networking.deadlines import Clock, Deadline
assert 'GH_REF_TOKEN' not in os.environ
clock = Clock()
with inherited_main_ref(Deadline(clock, clock.now()+10)) as (deadline, channel):
    assert channel and channel.current(deadline) and channel.final(deadline)
"""
        clock = Clock()
        reader.deadline = Deadline(clock, clock.now() + 20)
        with patch.dict(os.environ, {"GH_REF_TOKEN": "private"}):
            raw, status = live_checks._capture(
                [sys.executable, *STRICT_FLAGS, "-c", probe],
                10,
                live_checks._Cancellation(),
                guardian,
            )
        self.assertEqual((raw, status), (b"", 0))
        self.assertTrue(guardian.final_accepted)
        self.assertEqual(reader.current.call_count, 2)
