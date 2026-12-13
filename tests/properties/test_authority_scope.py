"""Independent input, adapter and publisher controls for v3 authority scope."""

import os
import subprocess
import unittest
from unittest.mock import Mock, patch

from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.geofeed.scope import revision_authority
from ip_geofeed.github import issues
from ip_geofeed.github.reporting import decode_report
from tests import wire
from tools import live_checks

_EMPTY_POLICY = b'{"version":1,"delegations":[],"https_ports":[]}'
_OPEN = issues.TrackingIssue(42, "Fixture", "Earlier", "open", None)
_CLOSE = {"state": "closed", "state_reason": "completed"}
_EMPTY_OBSERVATION = wire.OBSERVED | {
    "snapshot_rows": 0,
    "collectors": 0,
    "matching_paths": 0,
    "prefixes": 0,
}


def _feed(count: int) -> bytes:
    return b"".join(f"11.0.{i // 256}.{i % 256}/32,,,,\r\n".encode("ascii") for i in range(count))


class RevisionScopeTests(unittest.TestCase):
    def test_counts_exact_prefixes_at_one_and_cap_and_rejects_overflow(self) -> None:
        nested = b'{"version":1,"delegations":["11.0.0.0/31"],"https_ports":[]}'
        shared = b'{"version":1,"delegations":["11.0.0.0/32"],"https_ports":[]}'
        for rows, policy, expected in (
            (1, _EMPTY_POLICY, 1),
            (1024, _EMPTY_POLICY, 1024),
            (1025, _EMPTY_POLICY, None),
            (1023, nested, 1024),
            (1024, nested, None),
            (1024, shared, 1024),
        ):
            with (
                self.subTest(rows=rows, policy=policy),
                patch(
                    "ip_geofeed.geofeed.scope.read_revision_inputs",
                    return_value=(_feed(rows), policy),
                ),
            ):
                accepted = revision_authority(wire.REVISION)
                self.assertEqual(None if accepted is None else accepted.count, expected)

    def test_invalid_lexical_csv_or_policy_never_supplies_scope(self) -> None:
        for feed, policy in (
            (b"", _EMPTY_POLICY),
            (_feed(1).replace(b"\r\n", b"\n"), _EMPTY_POLICY),
            (b'11.0.0.0/32,US,,"unterminated,\r\n', _EMPTY_POLICY),
            (b"2001:0DB8::/48,,,,\r\n2001:db8::/48,,,,\r\n", _EMPTY_POLICY),
            (_feed(1), b'{"version":1,"version":1,"delegations":[],"https_ports":[]}'),
            (_feed(1), b'{"version":1,"delegations":["11.0.0.1/31"],"https_ports":[]}'),
        ):
            with (
                self.subTest(feed=feed, policy=policy),
                patch("ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(feed, policy)),
            ):
                self.assertIsNone(revision_authority(wire.REVISION))

    def test_publisher_reads_exact_event_blobs_with_isolated_git_and_no_fallback(self) -> None:
        def reconcile() -> tuple[str, Mock]:
            client = Mock()
            client.find.return_value = _OPEN
            action = issues.update(
                client,
                lambda: wire.ATTEMPT,
                wire.forwarded(wire.document("audit", observations=wire.OBSERVED, authority=1)),
                wire.forwarded(wire.document("publication", observations={}, authority=1)),
                wire.REVISION,
                run=wire.BINDING,
            )
            return action, client

        expected_commands = [
            ("-t", wire.REVISION),
            ("-s", f"{wire.REVISION}:geofeed.csv"),
            ("-t", f"{wire.REVISION}:geofeed.csv"),
            ("blob", f"{wire.REVISION}:geofeed.csv"),
            ("-s", f"{wire.REVISION}:geofeed-policy.json"),
            ("-t", f"{wire.REVISION}:geofeed-policy.json"),
            ("blob", f"{wire.REVISION}:geofeed-policy.json"),
        ]
        feed = _feed(1)
        replies = [
            b"commit\n",
            f"{len(feed)}\n".encode("ascii"),
            b"blob\n",
            feed,
            f"{len(_EMPTY_POLICY)}\n".encode("ascii"),
            b"blob\n",
            _EMPTY_POLICY,
        ]
        for fault_at, bad in (
            (None, None),
            (1, b"99999999\n"),
            (2, b"tree\n"),
            (4, subprocess.CalledProcessError(1, "git")),
            (4, b"65537\n"),
            (6, b"corrupt"),
        ):
            with self.subTest(fault_at=fault_at, bad=bad):
                commands: list[tuple[str, ...]] = []

                def git(
                    argv: list[str],
                    *,
                    calls: list[tuple[str, ...]] = commands,
                    fault: int | None = fault_at,
                    error: bytes | subprocess.CalledProcessError | None = bad,
                    **kwargs: object,
                ) -> subprocess.CompletedProcess[bytes]:
                    self.assertEqual(
                        argv[:4], ["git", "--no-lazy-fetch", "--no-replace-objects", "cat-file"]
                    )
                    self.assertEqual(
                        kwargs["env"],
                        {
                            "PATH": "/synthetic/bin",
                            "GIT_CONFIG_NOSYSTEM": "1",
                            "GIT_CONFIG_GLOBAL": os.devnull,
                            "GIT_TERMINAL_PROMPT": "0",
                        },
                    )
                    self.assertEqual(kwargs["timeout"], 10)
                    i = len(calls)
                    calls.append(tuple(argv[4:]))
                    if i == fault:
                        if isinstance(error, subprocess.CalledProcessError):
                            raise error
                        assert isinstance(error, bytes)
                        return subprocess.CompletedProcess(argv, 0, error)
                    return subprocess.CompletedProcess(argv, 0, replies[i])

                with (
                    patch.dict(
                        os.environ,
                        {
                            "PATH": "/synthetic/bin",
                            "GH_ISSUE_TOKEN": "synthetic",
                            "GH_REF_TOKEN": "synthetic",
                            "GIT_CONFIG_COUNT": "1",
                            "GIT_DIR": "synthetic",
                            "HTTPS_PROXY": "http://proxy.example",
                        },
                        clear=True,
                    ),
                    patch("ip_geofeed.geofeed.files.subprocess.run", side_effect=git),
                ):
                    action, client = reconcile()
                if fault_at is None:
                    self.assertEqual(action, "closed")
                    client.write.assert_called_once_with(_OPEN, _CLOSE)
                    self.assertEqual(commands, expected_commands)
                else:
                    self.assertEqual(action, "updated")
                    self.assertIn(
                        "authority-scope-unavailable", client.write.call_args.args[1]["body"]
                    )
                    self.assertEqual(commands, expected_commands[: fault_at + 1])

    def test_recovery_is_pure_and_scope_and_attempt_precede_rendering(self) -> None:
        audit = decode_report(
            wire.encode(wire.document("audit", observations=wire.OBSERVED)),
            "audit",
            wire.REVISION,
        )
        publication = decode_report(
            wire.encode(wire.document("publication", observations={})),
            "publication",
            wire.REVISION,
        )
        warning = decode_report(
            wire.encode(wire.document("audit", observations=_EMPTY_OBSERVATION, prefixes=0)),
            "audit",
            wire.REVISION,
        )
        for left, right, count, window, verdict in (
            (audit, publication, 9, wire.ATTEMPT, "recover"),
            (warning, publication, 9, wire.ATTEMPT, "attention"),
            (None, publication, 9, wire.ATTEMPT, "invalid-evidence"),
            (audit, publication, 8, wire.ATTEMPT, "invalid-evidence"),
            (audit, publication, None, wire.ATTEMPT, "invalid-evidence"),
            (audit, publication, 9, None, "superseded"),
        ):
            with self.subTest(count=count, verdict=verdict):
                result = issues.decide_recovery(left, right, expected=count, window=window)
                self.assertEqual(result.decision, verdict)

    def test_publisher_retains_valid_warning_and_failure_but_not_stale_warning(self) -> None:
        warning = wire.document("audit", observations=_EMPTY_OBSERVATION, prefixes=0, authority=1)
        failure = wire.document("publication", observations={}, authority=9) | {
            "outcome": "failure",
            "findings": [
                {"stage": "publication", "severity": "failure", "code": "publication-byte-mismatch"}
            ],
        }
        for window, expected_warning in (
            (wire.ATTEMPT, True),
            (EvaluationWindow(wire.EVALUATED + wire.TICK, wire.EVALUATION_DAY.end), False),
        ):
            with (
                self.subTest(warning_in_attempt=expected_warning),
                patch(
                    "ip_geofeed.geofeed.scope.read_revision_inputs",
                    return_value=(wire.SCOPE_FEED, wire.POLICY),
                ),
            ):
                client = Mock()
                client.find.return_value = _OPEN
                action = issues.update(
                    client,
                    Mock(return_value=window),
                    wire.forwarded(warning),
                    wire.forwarded(failure),
                    wire.REVISION,
                    run=wire.BINDING,
                )
                self.assertEqual(action, "updated")
                body = client.write.call_args.args[1]["body"]
                self.assertIn("publication-byte-mismatch", body)
                self.assertEqual("no-observed-origin-routes" in body, expected_warning)
                self.assertIn(
                    "authority-scope-mismatch" if expected_warning else "missing or invalid report",
                    body,
                )

    def test_publisher_still_rejects_a_short_plan_if_the_adapter_guard_is_removed(self) -> None:
        short = wire.document("audit", observations=wire.OBSERVED, authority=1)
        frame = wire.child_output(wire.encode(short))
        with self.assertRaisesRegex(ValueError, "authority-scope-mismatch"):
            live_checks._report(
                frame,
                "audit",
                wire.REVISION,
                0,
                authority_count=9,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            )
        with patch.object(live_checks, "authority_scope_problem", return_value=None):
            exported = live_checks._report(
                frame,
                "audit",
                wire.REVISION,
                0,
                authority_count=9,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            )
        client = Mock()
        client.find.return_value = _OPEN
        publication = wire.document("publication", observations={})
        with patch(
            "ip_geofeed.geofeed.scope.read_revision_inputs",
            return_value=(wire.SCOPE_FEED, wire.POLICY),
        ):
            self.assertEqual(
                issues.update(
                    client,
                    lambda: wire.ATTEMPT,
                    exported,
                    wire.forwarded(publication),
                    wire.REVISION,
                    run=wire.BINDING,
                ),
                "updated",
            )
        self.assertIn("authority-scope-mismatch", client.write.call_args.args[1]["body"])
