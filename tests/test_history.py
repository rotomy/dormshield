"""Verify / diff / community tests, from demo exports only."""

import copy
import unittest

from dormshield.demo import demo_scan
from dormshield.history import (
    community_diff,
    community_summary,
    diff_scans,
    infer_finding_key,
    load_scan_data,
    render_community_diff_text,
    render_community_text,
    render_diff_text,
    render_verify_text,
    verify_scan,
)
from dormshield.report import render_json, result_to_dict


def export(scenario):
    return result_to_dict(demo_scan(scenario))


class TestLoadAndKeys(unittest.TestCase):
    def test_load_round_trip_and_rejects_garbage(self):
        data = load_scan_data(render_json(demo_scan()))
        self.assertEqual(data["tool"], "dormshield")
        for bad in ("not json", "[]", '{"findings": "nope"}',
                    '{"findings": [{"severity": "wild", "title": "x"}]}'):
            with self.assertRaises(ValueError, msg=bad):
                load_scan_data(bad)

    def test_keys_present_and_inferred_for_old_exports(self):
        data = export("dorm")
        keys = {f["key"] for f in data["findings"]}
        self.assertIn("listener:tcp:23", keys)
        self.assertIn("listener:udp:1900", keys)
        self.assertIn("gateway:http", keys)
        # Pre-key exports (v1.0/v1.1) still verify/diff via inference.
        old = copy.deepcopy(data)
        for finding in old["findings"]:
            finding.pop("key", None)
        inferred = {infer_finding_key(f) for f in old["findings"]}
        self.assertEqual(inferred, keys)


class TestDiffAndVerify(unittest.TestCase):
    def test_dorm_to_locked_resolves_everything(self):
        diff = diff_scans(export("dorm"), export("locked"))
        self.assertEqual(diff["old_counts"]["fix"], 2)
        self.assertEqual(diff["new_counts"]["fix"], 0)
        self.assertTrue(diff["resolved"])
        self.assertEqual(diff["still_open"], [])
        self.assertEqual(diff["newly_flagged"], [])
        text = render_diff_text(diff)
        self.assertIn("2 fixes -> 0 fixes", text)
        self.assertIn("Fixed or no longer flagged", text)

    def test_locked_to_iot_newly_flagged(self):
        diff = diff_scans(export("locked"), export("iot"))
        self.assertTrue(diff["newly_flagged"])
        self.assertIn("Newly flagged", render_diff_text(diff))

    def test_verify_fixed_improved_still_open(self):
        old = export("dorm")
        # Same scan: everything still open.
        same = verify_scan(old, export("dorm"))
        self.assertEqual(same["counts"]["still-open"], 6)
        self.assertEqual(same["counts"]["fixed"], 0)
        # Locked scan: everything fixed.
        fixed = verify_scan(old, export("locked"))
        self.assertEqual(fixed["counts"]["fixed"], 6)
        self.assertIn("6 fixed", render_verify_text(fixed))
        # Hand-downgrade Telnet fix -> check: improved, not fixed.
        tweaked = export("dorm")
        for finding in tweaked["findings"]:
            if finding["key"] == "listener:tcp:23":
                finding["severity"] = "check"
        improved = verify_scan(old, tweaked)
        self.assertEqual(improved["counts"]["improved"], 1)
        self.assertEqual(improved["counts"]["still-open"], 5)

    def test_verify_nothing_flagged(self):
        result = verify_scan(export("locked"), export("locked"))
        self.assertEqual(result["items"], [])
        self.assertIn("nothing to verify", render_verify_text(result))


class TestCommunity(unittest.TestCase):
    def test_demo_trio_summary(self):
        summary = community_summary([
            ("A", export("dorm")), ("B", export("iot")),
            ("C", export("locked"))])
        self.assertEqual(summary["participant_count"], 3)
        self.assertEqual(summary["people_with_fixes"], 2)
        self.assertTrue(summary["sample_data"])
        shared_keys = {p["key"] for p in summary["shared_patterns"]
                       if p["count"] >= 2}
        self.assertIn("listener:tcp:445", shared_keys)
        self.assertIn("gateway:http", shared_keys)
        self.assertTrue(summary["collective_actions"])
        text = render_community_text(summary)
        self.assertIn("SAMPLE DATA", text)
        self.assertIn("Nobody", text)
        for line in text.splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_needs_two_participants(self):
        with self.assertRaises(ValueError):
            community_summary([("Solo", export("dorm"))])


class TestCommunityDiff(unittest.TestCase):
    def test_demo_snapshot_movement_and_patterns(self):
        before = [("A", export("dorm")), ("B", export("iot")),
                  ("C", export("locked"))]
        after = [("A", export("locked")), ("B", export("dorm")),
                 ("C", export("locked"))]
        diff = community_diff(before, after)
        self.assertEqual(diff["before_totals"]["fix"], 7)
        self.assertEqual(diff["after_totals"]["fix"], 2)
        movement = {s["label"]: s["movement"] for s in diff["students"]}
        self.assertEqual(movement, {"A": "improved", "B": "improved",
                                    "C": "unchanged"})
        statuses = {p["key"]: p["status"] for p in diff["patterns"]}
        # Router Telnet and the off firewall existed only in B's IoT
        # snapshot; SMB 445 is still flagged for B afterwards.
        self.assertEqual(statuses["gateway:telnet"], "resolved")
        self.assertEqual(statuses["firewall:state"], "resolved")
        self.assertEqual(statuses["listener:tcp:445"], "still-flagged")
        smb = [p for p in diff["patterns"]
               if p["key"] == "listener:tcp:445"][0]
        self.assertEqual((smb["before_count"], smb["after_count"]), (2, 1))
        self.assertTrue(diff["sample_data"])
        text = render_community_diff_text(diff)
        self.assertIn("7 fixes -> 2 fixes", text)
        self.assertIn("Patterns resolved group-wide", text)
        self.assertIn("SAMPLE DATA", text)
        for line in text.splitlines():
            self.assertLessEqual(len(line), 80, line)

    def test_new_patterns_and_worse_movement(self):
        before = [("A", export("locked")), ("B", export("locked"))]
        after = [("A", export("dorm")), ("B", export("locked"))]
        diff = community_diff(before, after)
        self.assertEqual(diff["students"][0]["movement"], "worse")
        self.assertTrue(any(p["status"] == "new"
                            for p in diff["patterns"]))
        self.assertIn("Patterns newly flagged",
                      render_community_diff_text(diff))

    def test_joined_and_left_reported_not_dropped(self):
        before = [("A", export("dorm")), ("B", export("iot"))]
        after = [("A", export("locked")), ("D", export("locked"))]
        diff = community_diff(before, after)
        self.assertEqual(diff["joined"], ["D"])
        self.assertEqual(diff["left"], ["B"])
        text = render_community_diff_text(diff)
        self.assertIn("Joined since the first snapshot: D", text)
        self.assertIn("Shared only in the first snapshot: B", text)

    def test_no_matching_labels_and_duplicate_labels_rejected(self):
        with self.assertRaises(ValueError):
            community_diff([("A", export("dorm")), ("B", export("iot"))],
                           [("X", export("dorm")), ("Y", export("iot"))])
        with self.assertRaises(ValueError):
            community_diff([("A", export("dorm")), ("A", export("iot"))],
                           [("A", export("dorm")), ("B", export("iot"))])
        with self.assertRaises(ValueError):
            community_diff([("A", export("dorm"))],
                           [("A", export("dorm")), ("B", export("iot"))])


if __name__ == "__main__":
    unittest.main()
