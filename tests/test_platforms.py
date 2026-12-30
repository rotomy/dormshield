"""Tests for macOS lsof / Windows netstat parsing and the collection
fallback chain. Fixtures are recorded sample output in the real formats;
no command is actually run and no network is touched."""

import os
import tempfile
import unittest

from unittest import mock

from dormshield import checks
from dormshield.checks import collect_listeners, parse_lsof, parse_netstat

# Recorded-style macOS `lsof -nP -iTCP -sTCP:LISTEN` output: a wildcard
# listener, a loopback database, an IPv6 loopback SSH, one established
# connection (must be ignored), and lsof's truncated command names.
LSOF_TCP = """\
COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    456 julian   12u  IPv4 0x8f3a1b2c      0t0  TCP *:49152 (LISTEN)
ControlCe   789 julian    9u  IPv4 0x8f3a1c3d      0t0  TCP *:7000 (LISTEN)
mysqld     1024 julian   21u  IPv4 0x8f3a1d4e      0t0  TCP 127.0.0.1:3306 (LISTEN)
sshd       1234   root    3u  IPv6 0x8f3a1e5f      0t0  TCP [::1]:22 (LISTEN)
Google     2222 julian   30u  IPv4 0x8f3a1f60      0t0  TCP 192.168.1.42:50000->93.184.216.34:443 (ESTABLISHED)
garbage line with no useful columns
"""

# macOS `lsof -nP -iUDP` output: mDNS on all interfaces, a loopback DNS
# stub, one connected UDP client socket (must be ignored).
LSOF_UDP = """\
COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
mDNSRespo   321   _mdnsresponder    7u  IPv4 0x8f3a2071      0t0  UDP *:5353
dnsmasq     654   nobody    5u  IPv4 0x8f3a2182      0t0  UDP 127.0.0.1:53
Google     2222 julian   31u  IPv4 0x8f3a2293      0t0  UDP 192.168.1.42:53500->8.8.8.8:53
"""

# Windows `netstat -ano` output: SMB on both stacks, loopback MySQL, one
# established connection (ignored), UDP listeners, one UDP client socket.
NETSTAT = """\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    127.0.0.1:3306         0.0.0.0:0              LISTENING       9020
  TCP    192.168.1.42:50000     93.184.216.34:443      ESTABLISHED     2222
  UDP    0.0.0.0:5353           *:*                                    3210
  UDP    [::]:1900              *:*                                    5678
  UDP    192.168.1.42:53500     8.8.8.8:53                             2222
"""


class TestLsofParsing(unittest.TestCase):
    def test_tcp_listeners_with_program_names(self):
        listeners = parse_lsof(LSOF_TCP)
        self.assertEqual(
            [(lst.port, lst.address, lst.scope, lst.process, lst.pid)
             for lst in listeners],
            [(49152, "0.0.0.0", "all", "rapportd", 456),
             (7000, "0.0.0.0", "all", "ControlCe", 789),
             (3306, "127.0.0.1", "loopback", "mysqld", 1024),
             (22, "::1", "loopback", "sshd", 1234)],
        )

    def test_udp_listeners_skip_connected(self):
        listeners = parse_lsof(LSOF_UDP)
        self.assertEqual(
            [(lst.port, lst.scope, lst.protocol) for lst in listeners],
            [(5353, "all", "udp"), (53, "loopback", "udp")],
        )

    def test_empty_output(self):
        self.assertEqual(parse_lsof(""), [])


class TestNetstatParsing(unittest.TestCase):
    def test_listeners_with_pids_no_names(self):
        listeners = parse_netstat(NETSTAT)
        self.assertEqual(
            [(lst.port, lst.address, lst.scope, lst.protocol, lst.pid,
              lst.process) for lst in listeners],
            [(445, "0.0.0.0", "all", "tcp", 4, None),
             (445, "::", "all", "tcp", 4, None),
             (3306, "127.0.0.1", "loopback", "tcp", 9020, None),
             (5353, "0.0.0.0", "all", "udp", 3210, None),
             (1900, "::", "all", "udp", 5678, None)],
        )

    def test_empty_output(self):
        self.assertEqual(parse_netstat(""), [])


class TestCollectFallbackChain(unittest.TestCase):
    def test_macos_uses_lsof_when_no_proc(self):
        calls = []

        def fake_runner(command):
            calls.append(command)
            return LSOF_UDP if "-iUDP" in command else LSOF_TCP

        with tempfile.TemporaryDirectory() as empty:
            listeners, method = collect_listeners(
                proc_dir=empty, system="Darwin", runner=fake_runner,
                which=lambda name: None)
        self.assertEqual(calls, [["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"],
                                 ["lsof", "-nP", "-iUDP"]])
        self.assertIn("lsof", method)
        ports = {(lst.protocol, lst.port) for lst in listeners}
        self.assertEqual(ports, {("tcp", 22), ("tcp", 3306), ("tcp", 7000),
                                 ("tcp", 49152), ("udp", 53), ("udp", 5353)})

    def test_windows_uses_netstat_when_no_proc(self):
        def fake_runner(command):
            self.assertEqual(command, ["netstat", "-ano"])
            return NETSTAT

        with tempfile.TemporaryDirectory() as empty:
            listeners, method = collect_listeners(
                proc_dir=empty, system="Windows", runner=fake_runner,
                which=lambda name: None)
        self.assertIn("netstat", method)
        # SMB over IPv4+IPv6 collapses to one door; UDP doors included.
        self.assertEqual(
            [(lst.protocol, lst.port, lst.scope) for lst in listeners],
            [("tcp", 445, "all"), ("udp", 1900, "all"),
             ("tcp", 3306, "loopback"), ("udp", 5353, "all")])


if __name__ == "__main__":
    unittest.main()


class TestParserHardening(unittest.TestCase):
    """Negative paths: malformed OS output must skip rows, never crash,
    and never invent a listener that is not there."""

    def test_lsof_garbage_empty_and_truncated(self):
        self.assertEqual(parse_lsof(""), [])
        self.assertEqual(parse_lsof("COMMAND PID USER\n"), [])
        self.assertEqual(parse_lsof("only three tokens\n"), [])
        text = (
            "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
            "broken notapid user 3u IPv4 0x0 0t0 TCP *:notaport (LISTEN)\n"
            "broken 12 user 3u IPv4 0x0 0t0 TCP *:99999 (LISTEN)\n"
            "broken 12 user 3u IPv4 0x0 0t0 TCP [::1 (LISTEN)\n"
            "okd 34 user 3u IPv4 0x0 0t0 TCP *:8080 (LISTEN)\n"
        )
        self.assertEqual([lst.port for lst in parse_lsof(text)], [8080])

    def test_lsof_service_names_and_localhost(self):
        text = (
            "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
            "httpd 10 user 3u IPv4 0x0 0t0 TCP *:http (LISTEN)\n"
            "mysqld 11 user 3u IPv4 0x0 0t0 TCP localhost:mysql (LISTEN)\n"
        )
        listeners = parse_lsof(text)
        self.assertEqual([(lst.port, lst.scope) for lst in listeners],
                         [(80, "all"), (3306, "loopback")])

    def test_lsof_localized_state_and_known_non_listen(self):
        text = (
            "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
            "sshd 10 root 3u IPv4 0x0 0t0 TCP *:22 (ECOUTE)\n"
            "curl 11 user 3u IPv4 0x0 0t0 TCP 192.168.1.42:50000 (ESTABLISHED)\n"
        )
        self.assertEqual([lst.port for lst in parse_lsof(text)], [22])

    def test_lsof_permission_denied_partial_output(self):
        # lsof exits nonzero when some processes are inaccessible but
        # still prints the rows it could see; those rows still count.
        text = (
            "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
            "mysqld 11 user 3u IPv4 0x0 0t0 TCP 127.0.0.1:3306 (LISTEN)\n"
        )
        self.assertEqual(len(parse_lsof(text)), 1)

    def test_netstat_garbage_localized_and_service_names(self):
        self.assertEqual(parse_netstat(""), [])
        text = (
            "Active Connections\n"
            "  Proto  Local Address  Foreign Address  State  PID\n"
            "  TCP    0.0.0.0:http   0.0.0.0:0        ABHOEREN  1234\n"
            "  TCP    0.0.0.0:99999  0.0.0.0:0        LISTENING 1234\n"
            "  TCP    broken         also-broken      LISTENING nope\n"
            "  UDP    0.0.0.0:mdns   *:*                        3210\n"
        )
        listeners = parse_netstat(text)
        self.assertEqual([(lst.protocol, lst.port) for lst in listeners],
                         [("tcp", 80), ("udp", 5353)])

    def test_empty_lsof_output_falls_back_instead_of_claiming_clean(self):
        # Completely empty stdout means the tool failed (permission,
        # missing binary); DormShield must not report "no listeners"
        # as if the machine were verified quiet.
        def fake_runner(command):
            return ""

        with tempfile.TemporaryDirectory() as empty, \
                mock.patch.object(checks, "probe_ports", return_value=[]):
            listeners, method = collect_listeners(
                proc_dir=empty, system="Darwin", runner=fake_runner,
                which=lambda name: None)
        self.assertEqual(listeners, [])
        self.assertIn("probed common ports", method)
