"""Host-firewall parser, collector, finding, and report tests.

macOS/Windows inputs are recorded-style fixtures. No OS command is
actually run and no network is touched.
"""

import json
import unittest

from dormshield.checks import (
    FirewallInfo,
    Listener,
    NetworkInfo,
    ScanResult,
    build_findings,
    collect_firewall,
    parse_firewalld_state,
    parse_macos_firewall_state,
    parse_ufw_config,
    parse_ufw_status,
    parse_windows_firewall_profiles,
)
from dormshield.demo import demo_scan
from dormshield.report import confidence_notes, render_json


MAC_ON = "Firewall is enabled. (State = 1)\n"
MAC_OFF = "Firewall is disabled. (State = 0)\n"
MAC_BLOCK_ALL = (
    "Firewall is set to block all non-essential incoming connections. "
    "(State = 2)\n"
)

WINDOWS_ALL_ON = """\
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
"""

WINDOWS_MIXED = WINDOWS_ALL_ON.replace(
    "Public Profile Settings:\n"
    "----------------------------------------------------------------------\n"
    "State                                 ON",
    "Public Profile Settings:\n"
    "----------------------------------------------------------------------\n"
    "State                                 OFF",
)

WINDOWS_ALL_OFF = WINDOWS_ALL_ON.replace("ON", "OFF")


def quiet_network():
    return NetworkInfo(
        own_ip="192.168.1.42",
        subnet="192.168.1.0/24",
        gateway="192.168.1.1",
        gateway_source="routing table",
        gateway_open_ports=[],
        dns_servers=["192.168.1.1"],
        dns_works=True,
    )


class TestMacosFirewallParser(unittest.TestCase):
    def test_enabled_disabled_and_block_all(self):
        self.assertEqual(parse_macos_firewall_state(MAC_ON).state, "on")
        self.assertEqual(parse_macos_firewall_state(MAC_OFF).state, "off")
        block = parse_macos_firewall_state(MAC_BLOCK_ALL)
        self.assertEqual(block.state, "on")
        self.assertIn("block all", block.detail)
        self.assertEqual(block.confidence, "direct")

    def test_garbage_is_unknown_not_a_guess(self):
        self.assertIsNone(parse_macos_firewall_state(""))
        self.assertIsNone(parse_macos_firewall_state("State = 9"))
        self.assertIsNone(parse_macos_firewall_state("permission denied"))


class TestWindowsFirewallParser(unittest.TestCase):
    def test_all_profiles(self):
        self.assertEqual(
            parse_windows_firewall_profiles(WINDOWS_ALL_ON),
            {"Domain": "on", "Private": "on", "Public": "on"})
        self.assertEqual(
            parse_windows_firewall_profiles(WINDOWS_MIXED)["Public"],
            "off")

    def test_malformed_or_localized_values_are_ignored(self):
        text = (
            "Public Profile Settings:\nState                                 EIN\n"
            "Private Profile Settings:\nState                                 maybe\n"
            "Domain Profile Settings:\nFirewall Policy               BlockInbound\n"
        )
        self.assertEqual(parse_windows_firewall_profiles(text), {})
        self.assertEqual(parse_windows_firewall_profiles(""), {})


class TestLinuxFirewallParsers(unittest.TestCase):
    def test_ufw_status_and_config(self):
        self.assertEqual(parse_ufw_status("Status: active\n"), "on")
        self.assertEqual(parse_ufw_status("Status: inactive\n"), "off")
        self.assertIsNone(parse_ufw_status(
            "ERROR: You need to be root to run this script"))
        self.assertTrue(parse_ufw_config("ENABLED=yes\n"))
        self.assertFalse(parse_ufw_config('ENABLED="no"\n'))
        self.assertIsNone(parse_ufw_config("# no setting here\n"))

    def test_firewalld_state(self):
        self.assertEqual(parse_firewalld_state("running\n"), "on")
        self.assertEqual(parse_firewalld_state("not running\n"), "off")
        self.assertIsNone(parse_firewalld_state("command not found"))


class TestCollectFirewall(unittest.TestCase):
    def test_macos_and_windows_collectors(self):
        mac = collect_firewall(
            system="Darwin", runner=lambda command: MAC_ON)
        self.assertEqual((mac.state, mac.confidence), ("on", "direct"))

        windows = collect_firewall(
            system="Windows", runner=lambda command: WINDOWS_MIXED)
        self.assertEqual(windows.state, "partial")
        self.assertEqual(windows.profiles["Public"], "off")
        self.assertIn("does not determine", windows.detail)

    def test_unreadable_macos_windows_are_unknown(self):
        for system in ("Darwin", "Windows"):
            info = collect_firewall(
                system=system, runner=lambda command: "garbage")
            self.assertEqual(info.state, "unknown", system)
            self.assertEqual(info.confidence, "unknown", system)

    def test_linux_active_evidence_wins(self):
        outputs = {
            "firewall-cmd": "not running\n",
            "ufw": "Status: active\n",
        }
        info = collect_firewall(
            system="Linux",
            runner=lambda command: outputs[command[0]],
            which=lambda name: "/usr/bin/" + name,
            read_text=lambda path: "ENABLED=yes\n")
        self.assertEqual(info.state, "on")
        self.assertEqual(info.confidence, "direct")
        self.assertIn("ufw", info.source)

    def test_linux_inactive_is_best_effort_not_proof(self):
        outputs = {
            "firewall-cmd": "not running\n",
            "ufw": "Status: inactive\n",
        }
        info = collect_firewall(
            system="Linux",
            runner=lambda command: outputs[command[0]],
            which=lambda name: "/usr/bin/" + name,
            read_text=lambda path: "ENABLED=no\n")
        self.assertEqual(info.state, "off")
        self.assertEqual(info.confidence, "best-effort")
        self.assertIn("nftables", info.detail)
        self.assertIn("not proof", info.detail)

    def test_linux_config_only_and_no_evidence_are_unknown(self):
        configured = collect_firewall(
            system="Linux",
            runner=lambda command: None,
            which=lambda name: None,
            read_text=lambda path: "ENABLED=yes\n")
        self.assertEqual(configured.state, "unknown")
        self.assertIn("not treated as proof", configured.detail)

        missing = collect_firewall(
            system="Linux",
            runner=lambda command: None,
            which=lambda name: None,
            read_text=lambda path: None)
        self.assertEqual(missing.state, "unknown")
        self.assertIn("custom nftables", missing.detail)


class TestFirewallFindingsAndReports(unittest.TestCase):
    def finding_for(self, info):
        findings = build_findings(
            [Listener(8080, "127.0.0.1", "loopback")],
            quiet_network(), info)
        return [f for f in findings if f.key == "firewall:state"][0]

    def test_severity_by_state_and_confidence(self):
        cases = [
            (FirewallInfo(state="on", confidence="direct"), "ok"),
            (FirewallInfo(state="partial", confidence="direct",
                          profiles={"Public": "off"}), "check"),
            (FirewallInfo(state="off", confidence="direct"), "fix"),
            (FirewallInfo(state="off", confidence="best-effort",
                          detail="ufw reports inactive."), "check"),
            (FirewallInfo(state="unknown"), "info"),
        ]
        for info, severity in cases:
            finding = self.finding_for(info)
            self.assertEqual(finding.severity, severity, info)
            self.assertTrue(finding.fix, info)

    def test_partial_and_unknown_do_not_overclaim(self):
        partial = self.finding_for(FirewallInfo(
            state="partial", confidence="direct",
            detail="Windows reported profile states.",
            profiles={"Domain": "on", "Private": "on",
                      "Public": "off"}))
        self.assertIn("Public off", partial.explanation)
        self.assertIn("cannot tell which profile", partial.explanation)

        unknown = self.finding_for(FirewallInfo(
            detail="No readable evidence."))
        self.assertIn("Unknown does not mean off", unknown.explanation)

    def test_json_and_confidence_notes_carry_firewall(self):
        data = json.loads(render_json(demo_scan("iot")))
        self.assertEqual(data["firewall"]["state"], "off")
        self.assertEqual(data["firewall"]["profiles"]["Public"], "off")
        self.assertIn("firewall:state",
                      {f["key"] for f in data["findings"]})

        result = ScanResult(
            listeners=[], network=quiet_network(), findings=[],
            method="test", platform="Linux",
            firewall=FirewallInfo(
                state="off", confidence="best-effort",
                detail="ufw reports inactive."))
        notes = " ".join(confidence_notes(result))
        self.assertIn("best-effort on Linux", notes)
        self.assertIn("custom packet filter", notes)


if __name__ == "__main__":
    unittest.main()
