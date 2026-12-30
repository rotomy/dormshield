"""CLI smoke tests. Only --demo and explain paths run here, so no real
network is touched."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

from dormshield.cli import main

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(argv):
    """Call main() capturing stdout/stderr; return (code, out, err)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_scan_demo(self):
        code, out, _ = run_cli(["scan", "--demo"])
        self.assertEqual(code, 0)
        self.assertIn("SAMPLE DATA", out)
        self.assertIn("Summary:", out)

    def test_scan_demo_json(self):
        code, out, _ = run_cli(["scan", "--demo", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["sample_data"])

    def test_scan_demo_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.html")
            code, out, _ = run_cli(["scan", "--demo", "--html", path])
            self.assertEqual(code, 0)
            self.assertIn(path, out)
            with open(path, encoding="utf-8") as fh:
                page = fh.read()
            self.assertIn("SAMPLE DATA", page)

    def test_scan_html_unwritable_path_fails_politely(self):
        code, _, err = run_cli(
            ["scan", "--demo", "--html", "/nonexistent-dir-xyz/report.html"])
        self.assertEqual(code, 1)
        self.assertIn("Could not write", err)

    def test_explain_known_topic(self):
        code, out, _ = run_cli(["explain", "telnet"])
        self.assertEqual(code, 0)
        self.assertIn("Telnet", out)
        self.assertIn("What to do:", out)

    def test_explain_unknown_topic(self):
        code, _, err = run_cli(["explain", "warp-drive"])
        self.assertEqual(code, 2)
        self.assertIn("Available topics:", err)
        self.assertIn("telnet", err)

    def test_no_command_prints_help(self):
        code, out, _ = run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("scan", out)
        self.assertIn("explain", out)

    def test_help_flag(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("never scans", out.getvalue())

    def test_module_entry_point_subprocess(self):
        proc = subprocess.run(
            [sys.executable, "-m", "dormshield", "scan", "--demo", "--json"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["sample_data"])


if __name__ == "__main__":
    unittest.main()
