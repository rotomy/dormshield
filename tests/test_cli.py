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

    def test_demo_scenarios(self):
        for scenario in ("dorm", "iot", "locked"):
            code, out, _ = run_cli(["scan", "--demo", scenario])
            self.assertEqual(code, 0, scenario)
            self.assertIn("Overall posture:", out)
        code, out, _ = run_cli(["scan", "--demo", "locked"])
        self.assertIn("Looking quiet", out)

    def test_save_verify_diff_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = os.path.join(tmp, "before.json")
            code, out, _ = run_cli(["scan", "--demo", "dorm",
                                    "--save", saved])
            self.assertEqual(code, 0)
            self.assertIn("saved", out)
            self.assertTrue(os.path.exists(saved))
            code, out, _ = run_cli(["verify", saved, "--demo", "locked"])
            self.assertEqual(code, 0)
            self.assertIn("6 fixed", out)
            code, out, _ = run_cli(["scan", "--demo", "locked",
                                    "--diff", saved])
            self.assertEqual(code, 0)
            self.assertIn("2 fixes -> 0 fixes", out)
            code, out, _ = run_cli(["verify", saved, "--demo", "locked",
                                    "--json"])
            self.assertEqual(json.loads(out)["counts"]["fixed"], 6)

    def test_verify_and_diff_reject_bad_files(self):
        code, _, err = run_cli(["verify", "/nonexistent-xyz.json",
                                "--demo"])
        self.assertEqual(code, 2)
        self.assertIn("Could not read", err)
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w") as fh:
                fh.write("not a scan")
            code, _, err = run_cli(["scan", "--demo", "--diff", bad])
            self.assertEqual(code, 2)
            self.assertIn("not valid JSON", err)

    def test_community_demo_and_files(self):
        code, out, _ = run_cli(["community", "--demo"])
        self.assertEqual(code, 0)
        self.assertIn("community summary", out)
        self.assertIn("SAMPLE DATA", out)
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for scenario in ("dorm", "locked"):
                path = os.path.join(tmp, scenario + ".json")
                run_cli(["scan", "--demo", scenario, "--save", path])
                paths.append(path)
            code, out, _ = run_cli(
                ["community", "--labels", "Alex,Sam"] + paths)
            self.assertEqual(code, 0)
            self.assertIn("Alex", out)
            code, _, err = run_cli(["community", paths[0]])
            self.assertEqual(code, 2)
            self.assertIn("at least two", err)

    def test_community_demo_diff_and_files(self):
        code, out, _ = run_cli(["community", "--demo-diff"])
        self.assertEqual(code, 0)
        self.assertIn("community snapshot", out)
        self.assertIn("7 fixes -> 2 fixes", out)
        self.assertIn("SAMPLE DATA", out)
        code, out, _ = run_cli(["community", "--demo-diff", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["after_totals"]["fix"], 2)
        with tempfile.TemporaryDirectory() as tmp:
            paths = {}
            for name, scenario in (("a1", "dorm"), ("b1", "iot"),
                                   ("a2", "locked"), ("b2", "dorm")):
                path = os.path.join(tmp, name + ".json")
                run_cli(["scan", "--demo", scenario, "--save", path])
                paths[name] = path
            code, out, _ = run_cli(
                ["community", "--labels", "Alex,Sam",
                 "--before", paths["a1"], paths["b1"],
                 "--after", paths["a2"], paths["b2"]])
            self.assertEqual(code, 0)
            self.assertIn("Alex: improved", out)
            # Half a diff, and a label count that cannot match both
            # sets, are polite errors - not tracebacks.
            code, _, err = run_cli(
                ["community", "--before", paths["a1"], paths["b1"]])
            self.assertEqual(code, 2)
            self.assertIn("both --before and --after", err)
            code, _, err = run_cli(
                ["community", "--labels", "Alex",
                 "--before", paths["a1"], paths["b1"],
                 "--after", paths["a2"], paths["b2"]])
            self.assertEqual(code, 2)
            self.assertIn("--labels needs one name per export", err)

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
