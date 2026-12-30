"""Tests for terminal / HTML / JSON rendering, using demo data only."""

import json
import unittest

from dormshield.checks import Finding, NetworkInfo, ScanResult
from dormshield.demo import demo_scan
from dormshield.report import (
    render_html,
    render_json,
    render_terminal,
    summary_line,
)


class TestSummaryLine(unittest.TestCase):
    def test_counts_wording(self):
        self.assertEqual(
            summary_line({"fix": 2, "check": 1, "ok": 6, "info": 0}),
            "2 things to fix, 1 to check, 6 fine.")
        self.assertEqual(
            summary_line({"fix": 1, "check": 0, "ok": 0, "info": 0}),
            "1 thing to fix.")
        self.assertEqual(
            summary_line({"fix": 0, "check": 0, "ok": 0, "info": 0}),
            "Nothing to report.")


class TestTerminalReport(unittest.TestCase):
    def setUp(self):
        self.text = render_terminal(demo_scan())

    def test_sample_data_is_prominent(self):
        self.assertIn("SAMPLE DATA", self.text)
        self.assertGreaterEqual(self.text.count("SAMPLE DATA"), 2)

    def test_summary_and_sections(self):
        self.assertIn("Summary: 2 things to fix, 4 to check, 2 fine, 4 for info.",
                      self.text)
        for heading in ("Fix these", "Worth checking", "Looking fine",
                        "Good to know"):
            self.assertIn(heading, self.text)

    def test_fits_80_columns_and_no_percentages(self):
        for line in self.text.splitlines():
            self.assertLessEqual(len(line), 80, line)
        self.assertNotIn("%", self.text)

    def test_never_scans_others_boundary_stated(self):
        flat = " ".join(self.text.split())  # undo line wrapping
        self.assertIn("never scans other people's devices", flat)

    def test_real_scan_has_no_sample_banner(self):
        result = ScanResult(listeners=[], network=NetworkInfo(),
                            findings=[Finding("ok", "All quiet", "Nothing.")],
                            demo=False, method="test")
        self.assertNotIn("SAMPLE DATA", render_terminal(result))


class TestHtmlReport(unittest.TestCase):
    def setUp(self):
        self.page = render_html(demo_scan())

    def test_self_contained_no_external_assets(self):
        self.assertNotIn("http://", self.page)
        self.assertNotIn("https://", self.page)
        self.assertNotIn("<script", self.page)
        self.assertNotIn("<link", self.page)
        self.assertIn("<style>", self.page)

    def test_sample_banner_and_findings(self):
        self.assertIn("SAMPLE DATA", self.page)
        self.assertIn("Telnet", self.page)
        self.assertIn("badge-fix", self.page)

    def test_finding_text_is_escaped(self):
        result = ScanResult(
            listeners=[], network=NetworkInfo(),
            findings=[Finding("check", "<script>alert(1)</script>",
                              "a & b", "fix <now>")],
            demo=False, method="test")
        page = render_html(result)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("a &amp; b", page)


class TestJsonReport(unittest.TestCase):
    def test_demo_json_structure(self):
        data = json.loads(render_json(demo_scan()))
        self.assertEqual(data["tool"], "dormshield")
        self.assertTrue(data["demo"])
        self.assertTrue(data["sample_data"])
        self.assertEqual(data["summary"],
                         {"fix": 2, "check": 4, "ok": 2, "info": 4})
        self.assertEqual(len(data["findings"]), 12)
        ports = {lst["port"] for lst in data["listeners"]}
        self.assertEqual(ports, {22, 23, 445, 1900, 3306, 5173, 5353, 8080})
        for finding in data["findings"]:
            self.assertIn(finding["severity"], ("fix", "check", "ok", "info"))
            self.assertTrue(finding["title"])
            self.assertTrue(finding["explanation"])


if __name__ == "__main__":
    unittest.main()
