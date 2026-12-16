import hashlib
import io
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from http.client import HTTPException, HTTPResponse
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from ip_geofeed import runtime
from tools import bootstrap


class BootstrapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.tooling = self.root / ".tooling"
        for name in ("requirements.txt", "requirements-dev.txt"):
            (self.root / name).touch()
        (self.root / ".python-version").write_text("3.15.3\n", encoding="ascii")
        self.interpreter = SimpleNamespace(
            flags=SimpleNamespace(
                isolated=1,
                dont_write_bytecode=1,
                bytes_warning=2,
                dev_mode=True,
                warn_default_encoding=1,
            ),
            warnoptions=runtime.STRICT_WARNING_OPTIONS,
            implementation=SimpleNamespace(name="cpython"),
            version_info=(3, 15, 3, "final", 0),
            executable="/trusted/python",
        )
        self.enterContext(patch.object(bootstrap, "ROOT", self.root))
        self.enterContext(patch.object(runtime, "PIN", self.root / ".python-version"))
        self.enterContext(patch.object(runtime, "sys", self.interpreter))
        self.cwd = self.enterContext(patch.object(Path, "cwd", return_value=self.root))
        self.enterContext(patch.object(bootstrap, "sys", self.interpreter))
        self.enterContext(patch("tools.bootstrap.platform.system", return_value="Darwin"))
        self.enterContext(patch("tools.bootstrap.platform.machine", return_value="arm64"))
        self.fetch = self.enterContext(patch.object(bootstrap, "_download_archive", autospec=True))
        self.builder = self.enterContext(patch("tools.bootstrap.venv.EnvBuilder", autospec=True))
        self.pip = self.enterContext(patch("tools.bootstrap.subprocess.run", autospec=True))

    def assert_refuses_existing_tooling(self) -> None:
        with self.assertRaisesRegex(
            ValueError, r"\.tooling already exists; inspect it and move it aside"
        ):
            bootstrap.bootstrap()
        self.fetch.assert_not_called()
        self.builder.assert_not_called()
        self.pip.assert_not_called()

    def test_existing_directory_with_nested_symlink_is_untouched(self) -> None:
        target = self.root / "outside"
        target.mkdir()
        sentinel = target / "sentinel"
        sentinel.write_bytes(b"keep")
        library = self.tooling / "lib" / "python3.15"
        library.mkdir(parents=True)
        link = library / "site-packages"
        link.symlink_to(target, target_is_directory=True)

        self.assert_refuses_existing_tooling()

        self.assertEqual(list(self.tooling.iterdir()), [self.tooling / "lib"])
        self.assertEqual(link.readlink(), target)
        self.assertEqual(list(target.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_existing_dangling_symlink_is_untouched(self) -> None:
        missing = self.root / "missing"
        self.tooling.symlink_to(missing, target_is_directory=True)

        self.assert_refuses_existing_tooling()

        self.assertEqual(self.tooling.readlink(), missing)
        self.assertFalse(missing.exists())

    def test_existing_file_is_untouched(self) -> None:
        self.tooling.write_bytes(b"keep")

        self.assert_refuses_existing_tooling()

        self.assertEqual(self.tooling.read_bytes(), b"keep")

    def test_wrong_cwd_or_nonfinal_or_wrong_version_cannot_create_tooling(self) -> None:
        self.cwd.return_value = self.root / "scripts"
        with self.assertRaisesRegex(ValueError, "run bootstrap from the repository root"):
            bootstrap.bootstrap()
        self.cwd.return_value = self.root
        for version in ((3, 15, 3, "candidate", 1), (3, 15, 2, "final", 0)):
            with self.subTest(version=version):
                self.interpreter.version_info = version
                with self.assertRaisesRegex(SystemExit, r"use CPython 3\.15\.3 \(final\)"):
                    bootstrap.bootstrap()

        self.assertFalse(self.tooling.exists())
        self.fetch.assert_not_called()
        self.builder.assert_not_called()
        self.pip.assert_not_called()

    def test_symlink_manifests_cannot_create_tooling(self) -> None:
        for name in bootstrap.MANIFESTS:
            manifest = self.root / name
            backup = manifest.rename(self.root / "manifest-backup")
            manifest.symlink_to(backup)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "regular .* manifest"):
                bootstrap.bootstrap()
            manifest.unlink()
            backup.rename(manifest)

        self.assertFalse(self.tooling.exists())
        self.fetch.assert_not_called()
        self.builder.assert_not_called()
        self.pip.assert_not_called()

    def test_missing_runtime_flags_cannot_create_tooling(self) -> None:
        self.interpreter.flags.bytes_warning = 0
        with self.assertRaisesRegex(SystemExit, "strict geofeed launcher"):
            bootstrap.bootstrap()
        self.assertFalse(self.tooling.exists())
        self.pip.assert_not_called()

    def test_bad_archive_never_creates_venv_or_runs_pip(self) -> None:
        self.fetch.return_value = b"unverified archive"

        with self.assertRaisesRegex(ValueError, "archive SHA-256 verification failed"):
            bootstrap.bootstrap()

        self.builder.assert_not_called()
        self.pip.assert_not_called()
        self.assertEqual(list(self.tooling.iterdir()), [])
        self.fetch.reset_mock()
        self.assert_refuses_existing_tooling()

    def test_matching_hash_does_not_excuse_a_malformed_archive(self) -> None:
        destination = self.root / "actionlint"
        for data in (b"not a gzip archive", b"\x1f\x8b"):
            self.fetch.return_value = data
            with (
                self.subTest(data=data),
                self.assertRaisesRegex(ValueError, "^invalid actionlint archive$"),
            ):
                bootstrap.download_actionlint(
                    "darwin_arm64", hashlib.sha256(data).hexdigest(), destination
                )
        self.assertFalse(destination.exists())

    def test_response_over_limit_is_not_accepted_even_with_matching_hash(self) -> None:
        data = b"12345"
        self.fetch.return_value = data
        destination = self.root / "actionlint"
        with (
            patch.object(bootstrap, "MAX_ARCHIVE", 4),
            self.assertRaisesRegex(ValueError, "^actionlint download exceeds the size limit$"),
        ):
            bootstrap.download_actionlint(
                "darwin_arm64", hashlib.sha256(data).hexdigest(), destination
            )
        self.assertFalse(destination.exists())

    def test_verified_archive_is_installed_in_fresh_venv(self) -> None:
        executable = b"synthetic actionlint binary"
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            member = tarfile.TarInfo("actionlint")
            member.size = len(executable)
            tar.addfile(member, io.BytesIO(executable))
        data = archive.getvalue()
        pin = hashlib.sha256(data).hexdigest()
        self.fetch.return_value = data

        def create(path: Path) -> None:
            self.assertEqual(path, self.tooling)
            (path / "bin").mkdir()

        self.builder.return_value.create.side_effect = create
        with (
            patch.dict(bootstrap.ACTIONLINT_ASSETS, {("Darwin", "arm64"): ("darwin_arm64", pin)}),
            patch.object(bootstrap, "MAX_ARCHIVE", len(data)),
            redirect_stdout(io.StringIO()),
        ):
            bootstrap.bootstrap()

        self.builder.assert_called_once_with(symlinks=True, with_pip=False)
        self.builder.return_value.create.assert_called_once_with(self.tooling)
        self.pip.assert_called_once()
        (command,) = self.pip.call_args.args
        self.assertEqual(
            command[: len(runtime.STRICT_FLAGS) + 5],
            [
                "/trusted/python",
                *runtime.STRICT_FLAGS,
                "-m",
                "pip",
                "--python",
                str(self.tooling / "bin" / "python"),
            ],
        )
        self.assertEqual(command[-2:], ["-r", str(self.root / "requirements-dev.txt")])
        self.assertEqual(self.pip.call_args.kwargs["timeout"], 300)
        self.assertTrue(self.pip.call_args.kwargs["check"])
        self.assertIn("--require-hashes", command)
        self.assertIn("--only-binary=:all:", command)
        self.assertNotIn("--force-reinstall", command)
        self.assertEqual((self.tooling / "bin" / "actionlint").read_bytes(), executable)


class ActionlintDownloadTests(unittest.TestCase):
    def test_allowed_redirect_is_followed_without_reading_its_body(self) -> None:
        redirect = MagicMock(spec=HTTPResponse, status=302)
        redirect.__enter__.return_value = redirect
        redirect.getheaders.return_value = [
            ("Location", "https://release-assets.githubusercontent.com/release?token=synthetic%2F")
        ]
        final = MagicMock(spec=HTTPResponse, status=200)
        final.__enter__.return_value = final
        final.read.return_value = b"archive"
        with patch.object(bootstrap, "HTTPSConnection", autospec=True) as connect:
            connection = connect.return_value
            connection.getresponse.side_effect = [redirect, final]
            self.assertEqual(bootstrap._fetch_archive("fixture.tar.gz"), b"archive")

        self.assertEqual(
            connect.call_args_list,
            [
                call("github.com", timeout=30),
                call("release-assets.githubusercontent.com", timeout=30),
            ],
        )
        self.assertEqual(
            connection.request.call_args_list,
            [
                call("GET", "/rhysd/actionlint/releases/download/v1.7.12/fixture.tar.gz"),
                call("GET", "/release?token=synthetic%2F"),
            ],
        )
        redirect.read.assert_not_called()
        redirect.__exit__.assert_called_once()
        final.read.assert_called_once_with(4 * 1024 * 1024 + 1)
        final.__exit__.assert_called_once()
        self.assertEqual(connection.close.call_count, 2)

    def test_disallowed_or_ambiguous_redirect_is_not_followed(self) -> None:
        allowed = "https://release-assets.githubusercontent.com/release"
        for locations in (
            (),
            (allowed, allowed),
            ("/relative",),
            ("http://release-assets.githubusercontent.com/release",),
            ("https://other.example/release",),
            ("https://release-assets.githubusercontent.com:443/release",),
            ("https://user@release-assets.githubusercontent.com/release",),
            ("https://[invalid",),
            (allowed + "\n",),
        ):
            with (
                self.subTest(locations=locations),
                patch.object(bootstrap, "HTTPSConnection", autospec=True) as connect,
            ):
                redirect = connect.return_value.getresponse.return_value.__enter__.return_value
                redirect.status = 302
                redirect.getheaders.return_value = [("Location", value) for value in locations]

                with self.assertRaises(ValueError):
                    bootstrap._fetch_archive("fixture.tar.gz")

                connect.assert_called_once_with("github.com", timeout=30)
                redirect.read.assert_not_called()

    def test_redirect_chain_stops_at_limit(self) -> None:
        with (
            patch.object(bootstrap, "MAX_REDIRECTS", 1),
            patch.object(bootstrap, "HTTPSConnection", autospec=True) as connect,
        ):
            redirect = connect.return_value.getresponse.return_value.__enter__.return_value
            redirect.status = 307
            redirect.getheaders.return_value = [
                ("Location", "https://release-assets.githubusercontent.com/release")
            ]
            with self.assertRaises(ValueError):
                bootstrap._fetch_archive("fixture.tar.gz")
        self.assertEqual(connect.call_count, 2)
        redirect.read.assert_not_called()

    def test_transport_errors_do_not_escape_the_worker(self) -> None:
        output = io.BytesIO()
        for error in (HTTPException("synthetic remote detail"), ValueError("synthetic detail")):
            with (
                self.subTest(error=type(error).__name__),
                patch.object(bootstrap, "_fetch_archive", side_effect=error),
                patch.object(
                    bootstrap, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=output))
                ),
            ):
                self.assertEqual(bootstrap._download_worker("fixture.tar.gz"), 1)
        self.assertEqual(output.getvalue(), b"")

    def test_failed_worker_has_a_fixed_diagnostic(self) -> None:
        error = subprocess.CalledProcessError(1, ["synthetic"], stderr=b"synthetic remote detail")
        with (
            patch("tools.bootstrap.subprocess.run", side_effect=error) as run,
            self.assertRaisesRegex(ValueError, "^actionlint download failed$"),
        ):
            bootstrap._download_archive("fixture.tar.gz")
        self.assertEqual(run.call_args.kwargs["timeout"], 30)
        self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_stalled_worker_hits_the_operation_deadline(self) -> None:
        # The child only sleeps; it cannot enter the downloader or use a socket.
        with (
            patch.object(bootstrap, "_FETCH_WORKER", "import time; time.sleep(10)"),
            patch.object(bootstrap, "DOWNLOAD_TIMEOUT", 0.25),
            self.assertRaisesRegex(ValueError, "^actionlint download timed out$"),
        ):
            bootstrap._download_archive("fixture.tar.gz")
