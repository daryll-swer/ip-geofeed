import io
import os
import unittest
from unittest.mock import Mock, patch

from ip_geofeed.github.issues import main
from ip_geofeed.networking.deadlines import FetchError
from tests.support.fixtures import TEST_RUN
from tests.support.issue_api import REVISION, report

TRUSTED = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_REPOSITORY": "daryll-swer/ip-geofeed",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_WORKFLOW_REF": "daryll-swer/ip-geofeed/.github/workflows/live-audit.yml@refs/heads/main",
    "GITHUB_EVENT_NAME": "schedule",
    "GITHUB_SHA": REVISION,
    "GITHUB_RUN_ID": "10",
    "GITHUB_RUN_ATTEMPT": "2",
    "GH_ISSUE_TOKEN": "synthetic-credential",
}


class ReconcileCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.runtime = self.enterContext(patch("ip_geofeed.github.issues.runtime.require_runtime"))
        self.log = self.enterContext(patch("builtins.print"))
        self.transport = self.enterContext(patch("ip_geofeed.github.issues.Transport"))

    def test_runtime_requires_site_free_before_argument_handling(self) -> None:
        self.runtime.side_effect = SystemExit("runtime failure")
        with self.assertRaises(SystemExit):
            main(["--apply"])
        self.runtime.assert_called_once_with(no_site=True)
        self.transport.assert_not_called()

    def test_no_apply_does_not_construct_transport_even_in_trusted_context(self) -> None:
        with patch.dict(os.environ, TRUSTED, clear=True):
            self.assertEqual(main([]), 2)
        self.log.assert_called_once_with("issue-publisher-not-authorised")
        self.transport.assert_not_called()

    def test_apply_requires_exact_workflow_context(self) -> None:
        for field, values in (
            ("GITHUB_ACTIONS", ("", "TRUE")),
            ("GITHUB_REPOSITORY", ("Daryll-Swer/ip-geofeed", "other/ip-geofeed")),
            ("GITHUB_REF", ("refs/heads/topic", "refs/tags/main")),
            (
                "GITHUB_WORKFLOW_REF",
                ("", TRUSTED["GITHUB_WORKFLOW_REF"].replace("live-audit", "other")),
            ),
            ("GITHUB_EVENT_NAME", ("pull_request", "pull_request_target", "workflow_run")),
        ):
            for value in values:
                with (
                    self.subTest(field=field, value=value),
                    patch.dict(os.environ, dict(TRUSTED, **{field: value}), clear=True),
                ):
                    self.assertEqual(main(["--apply"]), 2)
        self.transport.assert_not_called()

    def test_abbreviated_apply_is_not_authorised(self) -> None:
        with (
            patch.dict(os.environ, TRUSTED, clear=True),
            patch("sys.stderr", new=io.StringIO()),
            self.assertRaises(SystemExit) as caught,
        ):
            main(["--app"])
        self.assertEqual(caught.exception.code, 2)
        self.transport.assert_not_called()

    def test_invalid_invocation_fails_before_transport(self) -> None:
        for key, value in (
            ("GITHUB_SHA", "A" * 40),
            ("GITHUB_RUN_ID", "0"),
            ("GITHUB_RUN_ATTEMPT", "02"),
            ("GH_ISSUE_TOKEN", ""),
            ("GH_ISSUE_TOKEN", "secret\nheader"),
        ):
            with (
                self.subTest(key=key),
                patch.dict(os.environ, dict(TRUSTED, **{key: value}), clear=True),
            ):
                self.assertEqual(main(["--apply"]), 2)
        self.transport.assert_not_called()
        self.assertNotIn("secret", str(self.log.call_args_list))

    def test_conclusions_and_results_are_forwarded_independently(self) -> None:
        audit, publication = report("audit"), report("publication")
        env = dict(
            TRUSTED,
            AUDIT_REPORT=audit,
            AUDIT_STATUS="failure",
            PUBLICATION_REPORT=publication,
            PUBLICATION_STATUS="success",
        )
        with (
            patch.dict(os.environ, env, clear=True),
            patch("ip_geofeed.github.issues.publisher_context") as context,
            patch("ip_geofeed.github.issues.update", return_value="updated") as update,
        ):
            issues, current = Mock(), Mock()
            context.return_value = (issues, current, REVISION, TEST_RUN)
            self.assertEqual(main(["--apply"]), 0)
        update.assert_called_once_with(
            issues,
            current,
            audit,
            publication,
            REVISION,
            run=TEST_RUN,
            audit_status="failure",
            publication_status="success",
        )
        self.log.assert_called_once_with("issue-updated")

    def test_postwrite_supersession_is_a_visible_cli_failure(self) -> None:
        with (
            patch.dict(os.environ, TRUSTED, clear=True),
            patch(
                "ip_geofeed.github.issues.update", side_effect=FetchError("issue-write-superseded")
            ),
        ):
            self.assertEqual(main(["--apply"]), 2)
        self.log.assert_called_once_with("issue-publisher-incomplete: issue-write-superseded")
