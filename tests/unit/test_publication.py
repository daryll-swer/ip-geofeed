import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.reports import Report
from ip_geofeed.github.client import GitHubAPI
from ip_geofeed.github.currency import current_run
from ip_geofeed.github.issues import (
    BOT,
    MARKER,
    PUBLISHER_REPOSITORY,
    TITLE,
    Issues,
    TrackingIssue,
    main,
    update,
)
from ip_geofeed.github.reporting import issue_lines
from ip_geofeed.networking.deadlines import Deadline
from ip_geofeed.networking.transport import Response
from ip_geofeed.publication.verification import WINDOW, verify_publication
from ip_geofeed.runtime import ROOT, STRICT_FLAGS
from tests.support import Timer, report_json, response

REVISION = "a" * 40
URL = "https://managed.example/feed"
NEW_URL = "https://redesign.example/pub"
DELEGATED_URL = "https://delegate.example/feed"
EXPECTED = b"8.8.8.0/24,US,,Example,0001\r\n"
STALE = b"8.8.8.0/24,US,,Example,0002\r\n"


def discover_url(url: str, report: Report) -> Discovery:
    report.done("authority")
    prefix = network("8.8.8.0/24")
    span = Span.of(prefix)
    return Discovery(
        (
            Selection(prefix, span, span, url, False),
            Selection(prefix, span, span, DELEGATED_URL, True),
        )
    )


class PublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.timer = Timer(WINDOW)
        self.report = Report("publication", REVISION)
        self.report.done("input")
        self.transport = Mock()

    def test_exact_decoded_bytes_not_rows_and_ignore_delegated_feed(self) -> None:
        self.transport.get.side_effect = [
            Response(200, EXPECTED.replace(b"\r\n", b"\n"), {"etag": '"old"'}, URL),
            Response(200, EXPECTED, {}, URL),
        ]
        discover = Mock(side_effect=lambda _, report: discover_url(URL, report))
        verify_publication(
            EXPECTED, discover, lambda _: True, self.transport, self.timer.deadline, self.report
        )
        self.assertEqual(self.report.outcome, "pass")
        self.assertEqual(self.transport.get.call_count, 2)
        self.assertIsNone(self.transport.get.call_args_list[0].kwargs["cached"])
        self.assertEqual(
            self.transport.get.call_args_list[1].kwargs["cached"].headers["etag"], '"old"'
        )
        discover.assert_called_once()
        self.assertEqual(self.timer.tick, 60)

    def test_full_bounded_window_refreshes_discovery_before_final_mismatch(self) -> None:
        discovery_times: list[float] = []

        def discover(_deadline: Deadline, report: Report) -> Discovery:
            discovery_times.append(self.timer.tick)
            return discover_url(URL if len(discovery_times) == 1 else NEW_URL, report)

        def fetch(url: str, _deadline: Deadline, *, cached: Response | None) -> Response:
            return Response(
                200,
                STALE,
                {"cache-control": "max-age=240, public", "age": "30", "etag": '"stale"'},
                url,
            )

        self.transport.get.side_effect = fetch
        verify_publication(
            EXPECTED, discover, lambda _: True, self.transport, self.timer.deadline, self.report
        )
        self.assertEqual(self.report.outcome, "failure")
        self.assertIn("publication-byte-mismatch", {item["code"] for item in self.report.findings})
        self.assertEqual(discovery_times, [0.0, WINDOW - 600])
        self.assertGreaterEqual(self.timer.tick, WINDOW - 60)
        self.assertLess(self.timer.tick, WINDOW)
        self.assertTrue(
            all(call.args[0] in {URL, NEW_URL} for call in self.transport.get.call_args_list)
        )
        first_new = next(
            call for call in self.transport.get.call_args_list if call.args[0] == NEW_URL
        )
        self.assertIsNone(first_new.kwargs["cached"])

    def test_whole_window_bounds_initial_discovery_and_final_fetch(self) -> None:
        def too_slow(deadline: Deadline, report: Report) -> Discovery:
            self.timer.sleep(WINDOW)
            deadline.remaining()
            return discover_url(URL, report)

        verify_publication(
            EXPECTED, too_slow, lambda _: True, self.transport, self.timer.deadline, self.report
        )
        self.assertEqual(self.report.outcome, "incomplete")
        self.transport.get.assert_not_called()
        self.timer = Timer(WINDOW)
        self.report = Report("publication", REVISION)

        def fetch(url: str, deadline: Deadline, *, cached: Response | None) -> Response:
            if self.timer.tick >= WINDOW - 600:
                self.timer.sleep(deadline.remaining())
                deadline.remaining()
            return Response(200, STALE, {}, url)

        self.transport.get.side_effect = fetch
        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            lambda deadline: bool(deadline.remaining()),
            self.transport,
            self.timer.deadline,
            self.report,
        )
        self.assertEqual(self.report.outcome, "incomplete")
        self.assertEqual(self.timer.tick, WINDOW)

    def test_superseded_during_poll_cannot_pass(self) -> None:
        self.transport.get.return_value = Response(200, STALE, {}, URL)
        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            lambda _: self.timer.tick < 60,
            self.transport,
            self.timer.deadline,
            self.report,
        )
        self.assertEqual(self.report.outcome, "superseded")
        self.assertEqual(self.transport.get.call_count, 1)

    def test_final_currency_timeout_cannot_turn_exact_bytes_into_pass(self) -> None:
        self.transport.get.return_value = Response(200, EXPECTED, {}, URL)
        count = 0

        def current(deadline: Deadline) -> bool:
            nonlocal count
            count += 1
            if count == 3:
                self.timer.sleep(deadline.remaining())
            return True

        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            current,
            self.transport,
            self.timer.deadline,
            self.report,
        )
        self.assertEqual(self.report.outcome, "incomplete")
        self.assertEqual(self.report.stages["publication"], "unevaluated")


class IssuesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = report_json("audit", REVISION)
        self.publication = report_json("publication", REVISION)
        self.issues = Mock()
        self.issues.find.return_value = None
        self.issues.api.pauses = 0

    def test_runtime_is_required_before_cli_parsing(self) -> None:
        with (
            patch(
                "ip_geofeed.github.issues.runtime.require_runtime",
                side_effect=SystemExit("runtime"),
            ),
            patch("ip_geofeed.github.issues.argparse.ArgumentParser") as parser,
            self.assertRaisesRegex(SystemExit, "runtime"),
        ):
            main(["--apply"])
        parser.assert_not_called()

    def test_no_apply_is_refused_before_transport(self) -> None:
        with (
            patch("sys.argv", ["ip_geofeed.github.issues.py"]),
            patch("ip_geofeed.github.issues.Transport") as network_client,
            patch("builtins.print"),
        ):
            self.assertEqual(main([]), 2)
        network_client.assert_not_called()

    def test_publisher_dispatch_without_site_packages_refuses_untrusted_context(self) -> None:
        # Start the real isolated source entrypoint, without the parent's workflow environment.
        result = subprocess.run(  # noqa: S603 - pinned interpreter and local source, no shell.
            [sys.executable, *STRICT_FLAGS, "-S", str(ROOT / "src"), "reconcile-issue", "--apply"],
            env={},
            capture_output=True,
            encoding="ascii",
            check=False,
            timeout=10,
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (
                2,
                "issue-publisher-not-authorised\n",
                "",
            ),
        )

    def test_apply_requires_exact_workflow_context_before_transport(self) -> None:
        for field, value in (
            ("GITHUB_ACTIONS", "True"),
            ("GITHUB_REPOSITORY", "owner/repo"),
            ("GITHUB_REPOSITORY", PUBLISHER_REPOSITORY.upper()),
            ("GITHUB_REF", "refs/heads/feature"),
            ("GITHUB_REF", "refs/tags/main"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_EVENT_NAME", ""),
        ):
            env = self.workflow_env("synthetic")
            env[field] = value
            with (
                self.subTest(field=field, value=value),
                patch.dict(os.environ, env, clear=True),
                patch("ip_geofeed.github.issues.Transport") as transport,
                patch("builtins.print") as log,
            ):
                self.assertEqual(main(["--apply"]), 2)
                transport.assert_not_called()
                log.assert_called_once_with("issue-publisher-not-authorised")

    def test_abbreviated_apply_is_not_authorisation(self) -> None:
        with (
            patch.dict(os.environ, self.workflow_env("synthetic"), clear=True),
            patch("sys.stderr"),
            patch("ip_geofeed.github.issues.Transport") as transport,
            self.assertRaises(SystemExit) as error,
        ):
            main(["--app"])
        self.assertEqual(error.exception.code, 2)
        transport.assert_not_called()

    def test_help_names_the_command_without_exposing_the_launcher_path(self) -> None:
        with (
            patch("sys.argv", ["/private/synthetic/path/geofeed"]),
            redirect_stdout(StringIO()) as output,
            self.assertRaises(SystemExit) as error,
        ):
            main(["--help"])
        self.assertEqual(error.exception.code, 0)
        self.assertIn("usage: geofeed reconcile-issue", output.getvalue())
        self.assertNotIn("/private/synthetic/path", output.getvalue())

    def workflow_env(self, token: str) -> dict[str, str]:
        return {
            "GITHUB_ACTIONS": "true",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REPOSITORY": PUBLISHER_REPOSITORY,
            "GITHUB_SHA": REVISION,
            "GITHUB_RUN_ID": "10",
            "GITHUB_RUN_ATTEMPT": "1",
            "GH_ISSUE_TOKEN": token,
            "AUDIT_REPORT": self.audit,
            "PUBLICATION_REPORT": self.publication,
        }

    def test_entrypoint_accepts_legacy_and_long_stateless_tokens(self) -> None:
        run = {
            "id": 10,
            "run_number": 7,
            "run_attempt": 1,
            "event": "push",
            "head_branch": "main",
            "head_sha": REVISION,
            "created_at": "2026-11-21T16:00:00Z",
            "head_repository": {"full_name": PUBLISHER_REPOSITORY},
        }
        for token in (
            "ghs_" + "a" * 36,
            "ghs_fixture_" + "a" * 40 + "." + "b" * 426 + "." + "c" * 40,
        ):
            replies = [
                response(run),
                response({"workflow_runs": [run], "total_count": 1}),
                response({"ref": "refs/heads/main", "object": {"type": "commit", "sha": REVISION}}),
                response([]),
            ]
            with (
                self.subTest(length=len(token)),
                patch.dict(os.environ, self.workflow_env(token), clear=True),
                patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
                patch("builtins.print") as log,
                patch(
                    "ip_geofeed.networking.transport.Transport._exchange", side_effect=replies
                ) as exchange,
            ):
                self.assertEqual(main(["--apply"]), 0)
                log.assert_called_once_with("issue-unchanged")
            self.assertEqual(exchange.call_count, 4)
            for call in exchange.call_args_list:
                self.assertEqual((call.args[0].host, call.args[0].port), ("api.github.com", 443))
                self.assertEqual(call.args[4] if len(call.args) > 4 else "GET", "GET")
            self.assertEqual(
                [call.kwargs.get("github_token") for call in exchange.call_args_list], [token] * 4
            )

    def test_entrypoint_token_rejections_are_named_and_do_not_start_transport(self) -> None:
        for token, code in (
            ("", "github-token-missing"),
            ("x" * 4097, "github-token-size-limit"),
            ("synthetic\r\nInjected: secret", "github-token-unsafe-header"),
            ("synthetic\u00e9", "github-token-unsafe-header"),
        ):
            with (
                self.subTest(code=code),
                patch.dict(os.environ, self.workflow_env(token), clear=True),
                patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
                patch("builtins.print") as log,
                patch("ip_geofeed.github.issues.Transport") as transport,
            ):
                self.assertEqual(main(["--apply"]), 2)
                transport.assert_not_called()
                log.assert_called_once_with(f"issue-publisher-incomplete: {code}")

    def test_entrypoint_emits_safe_fetch_error_code(self) -> None:
        with (
            patch.dict(os.environ, self.workflow_env("synthetic"), clear=True),
            patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
            patch("builtins.print") as log,
            patch(
                "ip_geofeed.networking.transport.Transport._exchange",
                return_value=response({}, status=401),
            ),
        ):
            self.assertEqual(main(["--apply"]), 2)
            log.assert_called_once_with(
                "issue-publisher-incomplete: github-http-status "
                "operation=workflow-run status=401 attempt=1 throttle=none"
            )

    def test_issue_api_only_edits_marked_bot_issue(self) -> None:
        marked = {
            "number": 9,
            "title": "Previous title",
            "state": "open",
            "body": MARKER + "\nprevious",
            "user": {"login": BOT},
        }
        another = {**marked, "number": 10, "user": {"login": "human"}}
        transport = Mock()
        transport.github_exchange.side_effect = [
            response([marked, another]),
            response(dict(marked, state="closed", state_reason="completed")),
        ]
        issues = Issues(GitHubAPI(transport, "token", Timer().deadline), "owner/repo")
        self.assertEqual(
            update(issues, lambda: True, self.audit, self.publication, REVISION), "closed"
        )
        operation = transport.github_exchange.call_args
        self.assertEqual(operation.args[0], "/repos/owner/repo/issues/9")
        self.assertEqual(
            operation.kwargs,
            {"method": "PATCH", "payload": {"state": "closed", "state_reason": "completed"}},
        )

    def test_only_complete_current_recovery_could_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(
            123, TITLE, MARKER + "\nprevious", "open", None
        )
        self.assertEqual(update(self.issues, lambda: True, self.audit, "", REVISION), "updated")
        self.assertNotEqual(self.issues.write.call_args.args[1].get("state"), "closed")
        self.issues.write.reset_mock()
        current = Mock(side_effect=[True, False])
        self.assertEqual(
            update(self.issues, current, self.audit, self.publication, REVISION), "superseded"
        )
        self.issues.write.assert_not_called()
        self.assertEqual(
            update(self.issues, lambda: True, self.audit, self.publication, REVISION), "closed"
        )
        self.assertEqual(self.issues.write.call_args.args[1]["state"], "closed")

    def test_null_missing_or_contradictory_report_evidence_cannot_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(
            123, TITLE, MARKER + "\nprevious", "open", None
        )
        for mode in ("audit", "publication"):
            document = json.loads(report_json(mode, REVISION))
            for field in document:
                missing = {key: value for key, value in document.items() if key != field}
                for altered in (missing, dict(document, **{field: None})):
                    with self.subTest(mode=mode, field=field, altered=altered):
                        self.issues.write.reset_mock()
                        audit, publication = self.audit, self.publication
                        if mode == "audit":
                            audit = json.dumps(altered)
                        else:
                            publication = json.dumps(altered)
                        self.assertEqual(
                            update(self.issues, lambda: True, audit, publication, REVISION),
                            "updated",
                        )
                        self.assertEqual(self.issues.write.call_args.args[1]["state"], "open")
            self.assertFalse(
                issue_lines(json.dumps(dict(document, outcome="failure")), mode, REVISION)[0]
            )

    def test_superseded_and_injected_report_never_publish_unsafe_text(self) -> None:
        report = Report("publication", REVISION)
        report.add("currency", "superseded", "main-revision-superseded")
        self.assertEqual(
            update(self.issues, lambda: True, self.audit, json.dumps(report.document()), REVISION),
            "superseded",
        )
        self.issues.find.assert_not_called()
        tampered = json.loads(report_json("audit", REVISION, "warning"))
        tampered["findings"][0]["code"] = "@someone https://user:secret@example.org"
        complete, lines = issue_lines(json.dumps(tampered), "audit", REVISION)
        self.assertFalse(complete)
        self.assertNotIn("secret", lines[0])
        self.assertIn("invalid report", lines[0])
        tampered["findings"][0].update({"code": "safe", "prefix": "127.0.0.0/8"})
        self.assertIn("invalid report", issue_lines(json.dumps(tampered), "audit", REVISION)[1][0])

    def test_run_currency_uses_bounded_pagination_without_ordering_assumption(self) -> None:
        repository = "owner/repo"
        run = {
            "id": 10,
            "run_number": 70,
            "run_attempt": 2,
            "event": "schedule",
            "head_branch": "main",
            "head_sha": REVISION,
            "created_at": "2026-11-21T16:00:00Z",
            "head_repository": {"full_name": repository},
        }
        earlier = [dict(run, id=100 + i, run_number=i) for i in range(1, 51)]
        transport = Mock()
        api = GitHubAPI(transport, "token", Timer().deadline)
        transport.github_exchange.side_effect = [
            response(run),
            response({"workflow_runs": earlier, "total_count": 51}),
            response({"workflow_runs": [run], "total_count": 51}),
        ]
        self.assertTrue(current_run(api, repository, REVISION, 10, 2))
        filter_string = transport.github_exchange.call_args_list[2].args[0]
        self.assertEqual(parse_qs(urlsplit(filter_string).query)["page"], ["2"])
        self.assertIn(">=2026", parse_qs(urlsplit(filter_string).query)["created"][0])
        transport.github_exchange.side_effect = [
            response(run),
            response({"workflow_runs": [dict(run, id=11, run_number=71), run], "total_count": 2}),
        ]
        self.assertFalse(current_run(api, repository, REVISION, 10, 2))
