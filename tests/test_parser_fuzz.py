"""Property-based fuzz tests for the lsof/netstat/proc parsers.

Smart R2 decision 8. Stdlib ``random`` with fixed seeds (no hypothesis
dependency): recorded-style fixture lines are mutated - characters
replaced/deleted/inserted, tokens dropped/duplicated/shuffled, lines
truncated - and the parsers must hold three invariants on every
mutant:

1. Never crash, whatever the OS (or a corrupted capture) prints.
2. Never invent a listener: every reported port is supported by the
   input text (its digits, or a known service name), the address is a
   real IP literal, the scope/protocol are from the known sets, and a
   pid is never negative.
3. Pure garbage with no listener evidence parses to no listeners.

These tests found real holes before they were written down as
invariants: mutated rows like ``999.999.999.999:80`` and negative pids
used to be reported as listeners. The parsers now reject both.
"""

import ipaddress
import random
import string
import unittest

from dormshield.checks import (
    SERVICE_NAME_PORTS,
    parse_lsof,
    parse_netstat,
    parse_proc_net_tcp,
    parse_proc_net_udp,
)

LSOF_SEED = """\
COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    456 julian   12u  IPv4 0x8f3a1b2c      0t0  TCP *:49152 (LISTEN)
mysqld     1024 julian   21u  IPv4 0x8f3a1d4e      0t0  TCP 127.0.0.1:3306 (LISTEN)
sshd       1234   root    3u  IPv6 0x8f3a1e5f      0t0  TCP [::1]:22 (LISTEN)
mDNSRespo   321   _mdns   7u  IPv4 0x8f3a2071      0t0  UDP *:5353
httpd        10 julian    3u  IPv4 0x8f3a2080      0t0  TCP *:http (LISTEN)
"""

NETSTAT_SEED = """\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    127.0.0.1:3306         0.0.0.0:0              LISTENING       9020
  UDP    0.0.0.0:5353           *:*                                    3210
  UDP    [::]:1900              *:*                                    5678
"""

# /proc/net/tcp rows: header, a loopback listener (state 0A), an
# established row (state 01, must never count), a wildcard listener.
PROC_TCP_SEED = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 ffff 100 0 0 10 0
   1: 2A01A8C0:C350 22D83B5D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 12346 1 ffff 100 0 0 10 0
   2: 00000000:0017 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 ffff 100 0 0 10 0
"""

PROC_UDP_SEED = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 22345 2 ffff 0
   1: 2A01A8C0:D0F3 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 22346 2 ffff 0
"""

ITERATIONS = 1500
ALPHABET = string.ascii_letters + string.digits + ".:[]*->()/%_- \t"


def mutate(text, rng):
    """One random corruption of ``text``."""
    lines = text.splitlines()
    kind = rng.randrange(6)
    if kind == 0 and text:  # replace a character
        pos = rng.randrange(len(text))
        return text[:pos] + rng.choice(ALPHABET) + text[pos + 1:]
    if kind == 1 and text:  # delete a slice
        pos = rng.randrange(len(text))
        return text[:pos] + text[pos + rng.randrange(1, 12):]
    if kind == 2 and text:  # insert garbage
        pos = rng.randrange(len(text))
        junk = "".join(rng.choice(ALPHABET)
                       for _ in range(rng.randrange(1, 10)))
        return text[:pos] + junk + text[pos:]
    if kind == 3 and lines:  # drop / duplicate / shuffle tokens
        index = rng.randrange(len(lines))
        tokens = lines[index].split()
        if tokens:
            action = rng.randrange(3)
            if action == 0:
                tokens.pop(rng.randrange(len(tokens)))
            elif action == 1:
                tokens.insert(rng.randrange(len(tokens) + 1),
                              rng.choice(tokens))
            else:
                rng.shuffle(tokens)
            lines[index] = " ".join(tokens)
        return "\n".join(lines)
    if kind == 4 and text:  # truncate
        return text[:rng.randrange(len(text))]
    # duplicate a line, possibly with a digit changed
    if lines:
        line = rng.choice(lines)
        lines.insert(rng.randrange(len(lines) + 1), line)
    return "\n".join(lines)


def assert_listeners_sane(test, listeners, text, port_supported):
    line_count = max(1, len(text.splitlines()))
    test.assertLessEqual(len(listeners), line_count)
    for lst in listeners:
        test.assertTrue(0 < lst.port < 65536, lst)
        test.assertIn(lst.protocol, ("tcp", "udp"), lst)
        test.assertIn(lst.scope, ("loopback", "all", "network"), lst)
        # A real IP literal, never a mutated non-address.
        ipaddress.ip_address(lst.address)
        test.assertTrue(lst.pid is None or lst.pid >= 0, lst)
        test.assertTrue(port_supported(lst.port, text),
                        "invented port {} not in input".format(lst.port))


def text_port_supported(port, text):
    if str(port) in text:
        return True
    lowered = text.lower()
    return any(name in lowered for name, mapped
               in SERVICE_NAME_PORTS.items() if mapped == port)


def proc_port_supported(port, text):
    return "{:04X}".format(port) in text.upper()


class TestParserFuzz(unittest.TestCase):
    def fuzz(self, parser, seed_text, seed, port_supported, **kwargs):
        rng = random.Random(seed)
        text = seed_text
        for iteration in range(ITERATIONS):
            # Mutate cumulatively half the time (drift far from the
            # fixture), from the clean seed the other half.
            base = text if iteration % 2 else seed_text
            text = mutate(base, rng)
            listeners = parser(text, **kwargs)  # must never raise
            assert_listeners_sane(self, listeners, text, port_supported)

    def test_lsof_fuzz(self):
        self.fuzz(parse_lsof, LSOF_SEED, seed=20261231,
                  port_supported=text_port_supported)

    def test_netstat_fuzz(self):
        self.fuzz(parse_netstat, NETSTAT_SEED, seed=20270101,
                  port_supported=text_port_supported)

    def test_proc_tcp_fuzz(self):
        self.fuzz(parse_proc_net_tcp, PROC_TCP_SEED, seed=20270102,
                  port_supported=proc_port_supported)

    def test_proc_udp_fuzz(self):
        self.fuzz(parse_proc_net_udp, PROC_UDP_SEED, seed=20270103,
                  port_supported=proc_port_supported)

    def test_every_truncation_prefix(self):
        for parser, seed_text in ((parse_lsof, LSOF_SEED),
                                  (parse_netstat, NETSTAT_SEED),
                                  (parse_proc_net_tcp, PROC_TCP_SEED),
                                  (parse_proc_net_udp, PROC_UDP_SEED)):
            for end in range(0, len(seed_text), 7):
                parser(seed_text[:end])  # must never raise

    def test_pure_garbage_invents_nothing(self):
        rng = random.Random(424242)
        # No TCP/UDP token anywhere: no listener evidence exists.
        safe_alphabet = "abdefghijklmnopqrsuvwxyz0123456789.:[]*()-_/ "
        for _ in range(300):
            lines = [" ".join(
                "".join(rng.choice(safe_alphabet)
                        for _ in range(rng.randrange(1, 14))).strip()
                for _ in range(rng.randrange(1, 9)))
                for _ in range(rng.randrange(1, 6))]
            text = "\n".join(lines)
            self.assertEqual(parse_lsof(text), [])
            self.assertEqual(parse_netstat(text), [])
        # Unicode, NULs, and very long lines are skipped, not fatal.
        weird = "\x00\xff\xfe TCP \U0001f600\n" + "x" * 100000 + "\n"
        self.assertEqual(parse_lsof(weird), [])
        self.assertEqual(parse_netstat(weird), [])
        self.assertEqual(parse_proc_net_tcp(weird), [])

    def test_mutated_non_address_and_negative_pid_rejected(self):
        # The exact holes the fuzz invariants exposed, pinned directly.
        self.assertEqual(parse_lsof(
            "x 5 u 3u IPv4 0x0 0t0 TCP 999.999.999.999:80 (LISTEN)"), [])
        self.assertEqual(parse_netstat(
            "TCP 999.1.1.1:80 0.0.0.0:0 LISTENING 4"), [])
        listeners = parse_lsof(
            "x -5 u 3u IPv4 0x0 0t0 TCP *:80 (LISTEN)")
        self.assertEqual([(lst.port, lst.pid) for lst in listeners],
                         [(80, None)])
        listeners = parse_netstat(
            "TCP 0.0.0.0:80 0.0.0.0:0 LISTENING -3")
        self.assertEqual([(lst.port, lst.pid) for lst in listeners],
                         [(80, None)])
        # Python's int() accepts "19_0" as 190 and a truncated proc
        # hex port "19" as 25; both invented listeners before the fix.
        self.assertEqual(parse_netstat(
            "UDP [::]:19_0 *:* 5678"), [])
        self.assertEqual(parse_lsof(
            "x 5 u 3u IPv4 0x0 0t0 TCP *:8_0 (LISTEN)"), [])
        self.assertEqual(parse_proc_net_udp(
            "header\n 0: 00000000:19 00000000:0000 07 0 0 0 0 0 123 2"), [])


if __name__ == "__main__":
    unittest.main()
