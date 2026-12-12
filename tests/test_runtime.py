import io
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from support import Timer, response

# isort: split
import check_python_release as release
import runtime_pin
from transport import FetchError

PIN = (3, 15, 3)
FINAL = (*PIN, "final", 0)


def row(version: str, *, latest: bool = False) -> dict[str, object]:
    return {
        "name": f"Python {version}",
        "version": 3,
        "is_published": True,
        "pre_release": False,
        "is_latest": latest,
    }


class RuntimePinTests(unittest.TestCase):
    def test_pin_requires_one_exact_version_and_does_not_echo_invalid_input(self) -> None:
        for contents in (
            b"3.15\n",
            b"3.15.03\n",
            b"3.15.3rc1\n",
            b"3.15.3\nprivate-data",
            b"3.15.3\n\n",
            b"\xff",
        ):
            with self.subTest(contents=contents), patch.object(runtime_pin, "PIN") as pin:
                pin.open.return_value = io.BytesIO(contents)
                with self.assertRaisesRegex(
                    SystemExit, r"^Python runtime incomplete:.*\.python-version\.$"
                ):
                    runtime_pin.require_runtime()

    def test_unreadable_pin_does_not_expose_path(self) -> None:
        with patch.object(runtime_pin, "PIN") as pin:
            pin.open.side_effect = PermissionError("private/path")
            with self.assertRaisesRegex(
                SystemExit, r"^Python runtime incomplete:.*\.python-version\.$"
            ):
                runtime_pin.require_runtime()

    def test_exact_final_cpython_passes(self) -> None:
        interpreter = SimpleNamespace(
            implementation=SimpleNamespace(name="cpython"), version_info=FINAL
        )
        with (
            patch.object(runtime_pin, "read_pin", return_value=PIN),
            patch.object(runtime_pin, "sys", interpreter),
        ):
            self.assertIsNone(runtime_pin.require_runtime())

    def test_wrong_patch_minor_prerelease_or_implementation_fails(self) -> None:
        cases = (
            ("cpython", (3, 15, 2, "final", 0)),
            ("cpython", (3, 16, 3, "final", 0)),
            ("cpython", (*PIN, "candidate", 1)),
            ("pypy", FINAL),
        )
        for implementation, version in cases:
            interpreter = SimpleNamespace(
                implementation=SimpleNamespace(name=implementation), version_info=version
            )
            with (
                self.subTest(implementation=implementation, version=version),
                patch.object(runtime_pin, "read_pin", return_value=PIN),
                patch.object(runtime_pin, "sys", interpreter),
            ):
                with self.assertRaisesRegex(SystemExit, r"use CPython 3\.15\.3 \(final\)\.$"):
                    runtime_pin.require_runtime()


class ReleaseTests(unittest.TestCase):
    def test_cli_rejects_wrong_runtime_before_creating_transport(self) -> None:
        interpreter = SimpleNamespace(
            implementation=SimpleNamespace(name="cpython"), version_info=(*PIN, "candidate", 1)
        )
        with (
            patch.object(runtime_pin, "read_pin", return_value=PIN),
            patch.object(runtime_pin, "sys", interpreter),
            patch.object(release, "Transport") as transport,
        ):
            with self.assertRaisesRegex(SystemExit, r"use CPython 3\.15\.3 \(final\)\.$"):
                release.main()
            transport.assert_not_called()

    def test_latest_uses_numeric_order_not_feed_order(self) -> None:
        releases = [row("3.15.10", latest=True), row("3.9.99"), row("3.15.3"), row("3.15.9")]
        self.assertEqual(release.latest_stable(response(releases), PIN), (3, 15, 10))

    def test_inconsistent_or_incomplete_release_lists_fail(self) -> None:
        pinned = row("3.15.3", latest=True)
        invalid = (
            [],
            {"results": [pinned], "next": "private-url"},
            [pinned, None],
            [pinned, {**row("3.16.0"), "pre_release": True}],
            [pinned, {**row("3.16.0"), "is_published": 1}],
            [pinned, {**row("3.16.0"), "version": 3.0}],
            [pinned, {**row("3.16.0"), "is_latest": "true"}],
            [pinned, row("3.16.0\nprivate-data")],
            [pinned, pinned],
            [row("3.16.0", latest=True)],
            [row("3.15.3")],
            [pinned, row("3.16.0")],
            [pinned, row("3.16.0", latest=True)],
        )
        for data in invalid:
            with self.subTest(data=data), self.assertRaises(FetchError):
                release.latest_stable(response(data), PIN)

    def test_bad_json_duplicate_fields_and_http_error_fail(self) -> None:
        reply = response([row("3.15.3", latest=True)])
        for bad in (
            replace(reply, body=b"["),
            replace(reply, body=b"\xff"),
            replace(reply, body=reply.body.replace(b'"version": 3', b'"version": 2, "version": 3')),
            replace(reply, status=206),
        ):
            with self.subTest(bad=bad), self.assertRaises(FetchError):
                release.latest_stable(bad, PIN)

    def test_cli_results_and_fixed_bounded_request(self) -> None:
        cases = (
            ([row("3.15.3", latest=True)], 0, "latest verified stable"),
            ([row("3.15.3"), row("3.16.0", latest=True)], 0, "**Warning:** Python 3.16.0"),
            ([{"name": "private-data"}], 2, "Incomplete:"),
        )
        for data, status, message in cases:
            with (
                self.subTest(status=status, message=message),
                patch.object(release, "read_pin", return_value=PIN),
                patch.object(release, "Clock", return_value=Timer().clock),
                patch.object(release, "Transport") as transport,
                redirect_stdout(io.StringIO()) as output,
            ):
                get = transport.return_value.get
                get.return_value = response(data)
                self.assertEqual(release.main(), status)
                self.assertIn(message, output.getvalue())
                self.assertNotIn("private-data", output.getvalue())
                url, deadline = get.call_args.args
                self.assertEqual(
                    url,
                    "https://www.python.org/api/v2/downloads/release/"
                    "?is_published=true&pre_release=false&version=3",
                )
                self.assertEqual(deadline.remaining(), 60)
                self.assertEqual(get.call_args.kwargs, {"limit": 1024 * 1024, "fixed": True})

    def test_transport_failure_or_expired_budget_is_incomplete(self) -> None:
        for fail_on_fetch in (True, False):
            timer = Timer()

            def delayed_response(
                *args: object, elapsed: Timer = timer, **kwargs: object
            ) -> release.Response:
                elapsed.sleep(60)
                return response([row("3.15.3", latest=True)])

            with (
                self.subTest(fail_on_fetch=fail_on_fetch),
                patch.object(release, "read_pin", return_value=PIN),
                patch.object(release, "Clock", return_value=timer.clock),
                patch.object(release, "Transport") as transport,
                redirect_stdout(io.StringIO()) as output,
            ):
                transport.return_value.get.side_effect = (
                    FetchError("network-io-unavailable") if fail_on_fetch else delayed_response
                )
                self.assertEqual(release.main(), 2)
                self.assertIn("Incomplete:", output.getvalue())
