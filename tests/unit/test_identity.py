"""Derive fork URLs from the repository, never from a PR or network response."""

import os
import unittest
from unittest.mock import patch

from ip_geofeed.domain.common import InputError
from ip_geofeed.identity import publication_url

ACTIONS = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_REPOSITORY": "Other-Org/public.feed",
    "DEFAULT_BRANCH": "Production",
    "GITHUB_REF": "refs/heads/Production",
    "GITHUB_EVENT_NAME": "push",
}
EXPECTED = "https://raw.githubusercontent.com/Other-Org/public.feed/Production/geofeed.csv"


class IdentityTests(unittest.TestCase):
    def test_local_remote_forms_and_remote_head(self) -> None:
        for remote in (
            "git@github.com:Other-Org/public.feed.git",
            "https://github.com/Other-Org/public.feed",
            "https://github.com/Other-Org/public.feed.git/",
            "ssh://git@github.com:22/Other-Org/public.feed.git",
        ):
            with (
                self.subTest(remote=remote),
                patch.dict(os.environ, {}, clear=True),
                patch(
                    "ip_geofeed.identity._git",
                    side_effect=[remote, "refs/remotes/origin/Production"],
                ),
            ):
                self.assertEqual(publication_url(), EXPECTED)

    def test_unsafe_or_missing_metadata_cannot_fall_back_to_upstream(self) -> None:
        valid = "https://github.com/owner/project"
        head = "refs/remotes/origin/main"
        for remote, ref in (
            ("https://github.com.example/owner/project", head),
            ("https://private@github.com/owner/project", head),
            ("https://github.com/owner/..", head),
            (valid + "\n" + valid, head),
            (valid, "refs/remotes/upstream/main"),
            (valid, "refs/remotes/origin/"),
            (valid, head + "\nprivate"),
        ):
            with (
                self.subTest(remote=remote, ref=ref),
                patch.dict(os.environ, {}, clear=True),
                patch("ip_geofeed.identity._git", side_effect=[remote, ref]),
                self.assertRaises(InputError) as caught,
            ):
                publication_url()
            self.assertNotIn("private", str(caught.exception))

    def test_actions_uses_only_exact_publishing_context(self) -> None:
        for event in ("push", "workflow_dispatch", "schedule"):
            with (
                patch.dict(os.environ, ACTIONS | {"GITHUB_EVENT_NAME": event}, clear=True),
                patch("ip_geofeed.identity._git") as git,
            ):
                self.assertEqual(publication_url(), EXPECTED)
                git.assert_not_called()
        for field, value in (
            ("GITHUB_ACTIONS", ""),
            ("GITHUB_SERVER_URL", "https://github.com.example"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_EVENT_NAME", "pull_request_target"),
            ("GITHUB_REF", "refs/tags/Production"),
            ("GITHUB_REF", "refs/heads/production"),
            ("DEFAULT_BRANCH", ""),
            ("GITHUB_REPOSITORY", ""),
        ):
            with (
                self.subTest(field=field, value=value),
                patch.dict(os.environ, ACTIONS | {field: value}, clear=True),
                patch("ip_geofeed.identity._git") as git,
                self.assertRaises(InputError),
            ):
                publication_url()
            git.assert_not_called()

    def test_branch_is_a_path_not_a_query_or_summary_markup(self) -> None:
        ref = "stable/rel#3" + chr(96)
        env = ACTIONS | {"DEFAULT_BRANCH": ref, "GITHUB_REF": "refs/heads/" + ref}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(publication_url(), EXPECTED.replace("Production", "stable/rel%233%60"))
