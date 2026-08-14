import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"

CERTBOT_OK = "#!/bin/sh\necho 'Successfully received certificate.'\nexit 0\n"
CERTBOT_RATE_LIMIT = "#!/bin/sh\necho 'too many certificates' >&2\nexit 1\n"
CERTBOT_BROKEN = "#!/bin/sh\necho 'boom' >&2\nexit 1\n"


def write_certbot_stub(directory, body):
    """Write an executable certbot stub into directory."""
    path = os.path.join(directory, "certbot")
    with open(path, "w") as handle:
        handle.write(body)
    os.chmod(path, 0o755)
    return path


def run_cli(*args, path_prefix=None, path=None):
    """Run 'python -m certbundle' with the working tree on PYTHONPATH.

    Args:
        args: Command line arguments for the CLI.
        path_prefix: Directory prepended to PATH, holding the certbot stub.
        path: Replacement PATH, used to hide the certbot binary.
    """
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    if path is not None:
        env["PATH"] = str(path)
    if path_prefix:
        env["PATH"] = f"{path_prefix}{os.pathsep}{env['PATH']}"
    return subprocess.run(
        [sys.executable, "-m", "certbundle", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


class TestCli(unittest.TestCase):
    def _run_with_stub(self, stub_body, *args):
        with tempfile.TemporaryDirectory() as stub_dir:
            write_certbot_stub(stub_dir, stub_body)
            return run_cli(
                "--domains",
                "a.example.com,b.example.com",
                "--certbot-email",
                "admin@example.com",
                *args,
                path_prefix=stub_dir,
            )

    def test_help_exits_zero(self):
        result = run_cli("--help")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SAN certificates", result.stdout)

    def test_missing_email_is_rejected(self):
        result = run_cli("--domains", "a.example.com")

        self.assertEqual(result.returncode, 2)
        self.assertIn("--certbot-email", result.stderr)

    def test_successful_run_reports_one_updated_chunk(self):
        result = self._run_with_stub(CERTBOT_OK)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[UPDATED] 1 chunk(s)", result.stdout)
        self.assertIn("[FAILED] 0 chunk(s)", result.stdout)

    def test_rate_limited_run_is_skipped_not_failed(self):
        result = self._run_with_stub(CERTBOT_RATE_LIMIT)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[SKIPPED:rate-limit] 1 chunk(s)", result.stdout)

    def test_broken_certbot_exits_non_zero(self):
        result = self._run_with_stub(CERTBOT_BROKEN)

        self.assertEqual(result.returncode, 1)
        self.assertIn("[FAILED] 1 chunk(s)", result.stdout)

    def test_missing_certbot_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as empty:
            result = run_cli(
                "--domains",
                "a.example.com",
                "--certbot-email",
                "admin@example.com",
                path=empty,
            )

        self.assertEqual(result.returncode, 127)
        self.assertIn("required command 'certbot' is not installed", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_chunk_size_splits_one_group_into_two_certificates(self):
        result = self._run_with_stub(CERTBOT_OK, "--chunk-size", "1")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[UPDATED] 2 chunk(s)", result.stdout)


if __name__ == "__main__":
    unittest.main()
