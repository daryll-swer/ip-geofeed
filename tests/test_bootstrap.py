import hashlib
import io
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import support  # noqa: F401 - makes scripts importable when running tests directly.

# isort: split
import bootstrap


class BootstrapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.tooling = self.root / ".tooling"
        (self.root / "requirements.txt").touch()
        (self.root / ".python-version").write_text("3.15.3\n", encoding="ascii")
        self.interpreter = SimpleNamespace(
            flags=SimpleNamespace(isolated=True),
            dont_write_bytecode=True,
            implementation=SimpleNamespace(name="cpython"),
            version_info=(3, 15, 3, "final", 0),
            executable="/trusted/python",
        )
        self.enterContext(
            patch.object(bootstrap, "__file__", str(self.root / "scripts" / "bootstrap.py"))
        )
        self.cwd = self.enterContext(patch.object(bootstrap.Path, "cwd", return_value=self.root))
        self.enterContext(patch.object(bootstrap, "sys", self.interpreter))
        self.enterContext(patch.object(bootstrap.platform, "system", return_value="Darwin"))
        self.enterContext(patch.object(bootstrap.platform, "machine", return_value="arm64"))
        self.opener = self.enterContext(patch.object(bootstrap, "build_opener", autospec=True))
        self.builder = self.enterContext(patch.object(bootstrap.venv, "EnvBuilder", autospec=True))
        self.pip = self.enterContext(patch.object(bootstrap.subprocess, "run", autospec=True))

    def assert_refuses_existing_tooling(self) -> None:
        with self.assertRaisesRegex(
            ValueError, r"\.tooling already exists; inspect it and move it aside"
        ):
            bootstrap.bootstrap()
        self.opener.assert_not_called()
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
                with self.assertRaisesRegex(ValueError, "exact final CPython"):
                    bootstrap.bootstrap()

        self.assertFalse(self.tooling.exists())
        self.opener.assert_not_called()
        self.builder.assert_not_called()
        self.pip.assert_not_called()

    def test_bad_archive_never_creates_venv_or_runs_pip(self) -> None:
        self.opener.return_value.open.return_value = io.BytesIO(b"unverified archive")

        with self.assertRaisesRegex(ValueError, "archive SHA-256 verification failed"):
            bootstrap.bootstrap()

        self.builder.assert_not_called()
        self.pip.assert_not_called()
        self.assertEqual(list(self.tooling.iterdir()), [])
        self.opener.reset_mock()
        self.assert_refuses_existing_tooling()

    def test_verified_archive_is_installed_in_fresh_venv(self) -> None:
        executable = b"synthetic actionlint binary"
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            member = tarfile.TarInfo("actionlint")
            member.size = len(executable)
            tar.addfile(member, io.BytesIO(executable))
        data = archive.getvalue()
        pin = hashlib.sha256(data).hexdigest()
        self.opener.return_value.open.return_value = io.BytesIO(data)

        def create(path: Path) -> None:
            self.assertEqual(path, self.tooling)
            (path / "bin").mkdir()

        self.builder.return_value.create.side_effect = create
        with (
            patch.dict(bootstrap.ACTIONLINT_ASSETS, {("Darwin", "arm64"): ("darwin_arm64", pin)}),
            redirect_stdout(io.StringIO()),
        ):
            bootstrap.bootstrap()

        self.builder.assert_called_once_with(symlinks=True, with_pip=False)
        self.builder.return_value.create.assert_called_once_with(self.tooling)
        self.pip.assert_called_once()
        (command,) = self.pip.call_args.args
        self.assertEqual(
            command[:7],
            [
                "/trusted/python",
                "-I",
                "-B",
                "-m",
                "pip",
                "--python",
                str(self.tooling / "bin" / "python"),
            ],
        )
        self.assertIn("--require-hashes", command)
        self.assertIn("--only-binary=:all:", command)
        self.assertNotIn("--force-reinstall", command)
        self.assertEqual((self.tooling / "bin" / "actionlint").read_bytes(), executable)
