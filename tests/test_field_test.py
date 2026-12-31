"""Field-test kit tests: capture shape, redaction, fixture replay.

No real command runs and no network is touched; runners are fakes and
the fixture is a synthetic recorded-style Mac capture. When Julian's
real capture comes back, drop the reviewed file into tests/fixtures/
as field_test_*.txt and the replay test below picks it up.
"""

import glob
import os
import subprocess
import unittest

from dormshield.checks import (
    parse_lsof,
    parse_macos_firewall_state,
    parse_netstat,
    parse_windows_firewall_profiles,
)
from dormshield.field_test import (
    capture_command,
    collect_field_test,
    commands_for_system,
    parse_field_test_sections,
    redact,
)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "fixtures")


class FakeProc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class TestRedact(unittest.TestCase):
    def test_username_home_hostname_mac(self):
        text = ("/Users/julian/project julian MacBook-Pro.local "
                "ether aa:bb:cc:dd:ee:ff user=julianx")
        out = redact(text, username="julian", home="/Users/julian",
                     hostname="MacBook-Pro.local")
        self.assertNotIn("/Users/julian", out)
        self.assertNotIn("MacBook-Pro", out)
        self.assertNotIn("aa:bb", out)
        self.assertIn("<home>/project", out)
        self.assertIn("<mac-address>", out)
        # Whole-token only: a different user whose name starts the same
        # way is not mangled.
        self.assertIn("julianx", out)


class TestCapture(unittest.TestCase):
    def test_windows_mac_forms_redacted(self):
        # ipconfig uses hyphens; route print uses spaces. Both are
        # hardware identifiers that must not survive the capture.
        text = ("Physical Address. . . : AA-BB-CC-DD-EE-FF\n"
                " 12...aa bb cc dd ee ff ......Intel Wi-Fi\n")
        out = redact(text, username="julian", home="C:\\Users\\julian",
                     hostname="DESKTOP-XYZ")
        self.assertNotIn("AA-BB", out)
        self.assertNotIn("aa bb", out)
        self.assertEqual(out.count("<mac-address>"), 2)

    def test_windows_commands_cover_what_dormshield_parses(self):
        commands = dict(commands_for_system("Windows"))
        for needed in ("netstat", "windows-firewall", "ipconfig",
                       "dns-servers", "nslookup", "route-print"):
            self.assertIn(needed, commands)
        self.assertEqual(commands["netstat"], ["netstat", "-ano"])
        self.assertIn("dnsservers", commands["dns-servers"])

    def test_mac_commands_cover_what_dormshield_parses(self):
        labels = [label for label, _ in commands_for_system("Darwin")]
        for needed in ("lsof-tcp", "lsof-udp", "route-default",
                       "scutil-dns", "macos-firewall"):
            self.assertIn(needed, labels)

    def test_missing_command_and_timeout_are_sections_not_crashes(self):
        def missing(command):
            raise FileNotFoundError(command[0])

        def slow(command):
            raise subprocess.TimeoutExpired(command, 20)

        self.assertIn("not found",
                      capture_command("x", ["nope"], runner=missing)["stderr"])
        self.assertIn("timed out",
                      capture_command("x", ["slow"], runner=slow)["stderr"])

    def test_collect_shape_and_redaction(self):
        def runner(command):
            return FakeProc(stdout="julian /Users/julian aa:bb:cc:dd:ee:ff\n")

        text = collect_field_test(
            system="Darwin", runner=runner,
            scan_runner=lambda: ("scan text", '{"tool": "dormshield"}'))
        self.assertIn("DormShield field test capture", text)
        self.assertIn("SECTION: lsof-tcp", text)
        self.assertIn("SECTION: dormshield-scan", text)
        self.assertIn("SECTION: dormshield-json", text)
        self.assertNotIn("aa:bb:cc", text)
        sections = parse_field_test_sections(text)
        self.assertIn("lsof-tcp", sections)
        self.assertEqual(sections["dormshield-json"],
                         '{"tool": "dormshield"}')


class TestFixtureReplay(unittest.TestCase):
    def test_sample_mac_fixture_replays_through_real_parsers(self):
        path = os.path.join(FIXTURES, "field_test_mac_sample.txt")
        with open(path, encoding="utf-8") as fh:
            sections = parse_field_test_sections(fh.read())
        tcp = parse_lsof(sections["lsof-tcp"])
        udp = parse_lsof(sections["lsof-udp"])
        self.assertEqual([lst.port for lst in tcp], [49152, 7000, 3306])
        self.assertEqual([lst.port for lst in udp], [5353])
        self.assertIn("gateway: 192.168.1.1", sections["route-default"])
        self.assertIn("nameserver[0] : 192.168.1.1", sections["scutil-dns"])

    def test_sample_windows_fixture_replays_through_real_parsers(self):
        # Synthetic recorded-style capture: proves the Windows flow is
        # ready for a real volunteer, without claiming one has run it.
        path = os.path.join(FIXTURES, "field_test_windows_sample.txt")
        with open(path, encoding="utf-8") as fh:
            sections = parse_field_test_sections(fh.read())
        listeners = parse_netstat(sections["netstat"])
        self.assertEqual(
            [(lst.protocol, lst.port) for lst in listeners],
            [("tcp", 135), ("tcp", 445), ("tcp", 445),
             ("tcp", 11434), ("udp", 5353), ("udp", 5355)])
        profiles = parse_windows_firewall_profiles(
            sections["windows-firewall"])
        self.assertEqual(profiles, {"Domain": "on", "Private": "on",
                                    "Public": "off"})
        self.assertIn("DNS Servers", sections["ipconfig"])
        self.assertIn("192.168.1.1", sections["dns-servers"]
                      + sections["nslookup"])
        self.assertIn("<mac-address>", sections["ipconfig"])

    def test_every_field_test_fixture_replays_without_crashing(self):
        # Future real captures dropped into tests/fixtures/ are replayed
        # automatically; a parser crash on real output fails here first.
        paths = glob.glob(os.path.join(FIXTURES, "field_test_*.txt"))
        self.assertTrue(paths)
        for path in paths:
            with open(path, encoding="utf-8") as fh:
                sections = parse_field_test_sections(fh.read())
            for label in ("lsof-tcp", "lsof-udp"):
                if label in sections:
                    parse_lsof(sections[label])  # must not raise
            if "netstat" in sections:
                parse_netstat(sections["netstat"])
            if "macos-firewall" in sections:
                parse_macos_firewall_state(sections["macos-firewall"])
            if "windows-firewall" in sections:
                parse_windows_firewall_profiles(
                    sections["windows-firewall"])


if __name__ == "__main__":
    unittest.main()
