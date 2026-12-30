"""Tests for macOS lsof / Windows netstat parsing and the collection
fallback chain. Fixtures are recorded sample output in the real formats;
no command is actually run and no network is touched."""

import os
import tempfile
import unittest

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
