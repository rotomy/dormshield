"""Tests for fact collection and findings logic. No real network is touched:
every input is a fixture string or a hand-built fact object."""

import os
import tempfile
import unittest

from dormshield.checks import (
    Listener,
    NetworkInfo,
    build_findings,
    classify_bind,
    collect_listeners,
    dedupe_listeners,
    map_socket_owners,
    parse_proc_net_tcp,
    parse_proc_net_udp,
    parse_resolv_conf,
    parse_route,
    summarize,
)
from dormshield.demo import demo_scan
from dormshield.knowledge import SERVICES, TOPICS, UDP_SERVICES, lookup_topic

# Realistic /proc/net/tcp contents: MySQL on loopback, Telnet on all
# interfaces, one established connection (state 01, must be ignored),
# and one malformed line (must be skipped, not fatal).
PROC_TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0
   1: 00000000:0017 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0016 0201A8C0:C350 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000000000000000 20 0 0 10 0
   3: garbage line here
"""

# /proc/net/tcp6: SSH on ::1, SMB on :: (all interfaces).
PROC_TCP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 44444 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:01BD 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0000000000000000 100 0 0 10 0
"""


# /proc/net/udp: mDNS on all interfaces (state 07, no peer), a loopback
# DNS stub, the DHCP client, and one connected client socket (state 01
# with a real peer - must be ignored, it is not a listening door).
PROC_UDP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   999        0 66666 2 0000000000000000 0
   1: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   999        0 77777 2 0000000000000000 0
   2: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 88888 2 0000000000000000 0
   3: 2A01A8C0:D8F0 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 99999 2 0000000000000000 0
"""

PROC_ROUTE = """\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
"""

RESOLV_CONF = """\
# comment line
nameserver 192.168.1.1
nameserver 1.1.1.1 ; trailing comment
search dorm.example.edu
options ndots:2
"""


def quiet_network(**overrides):
    """A network fact set that produces only info/ok findings."""
    facts = dict(
        own_ip="192.168.1.42",
        subnet="192.168.1.0/24",
        gateway="192.168.1.1",
        gateway_source="routing table",
        gateway_open_ports=[],
        dns_servers=["192.168.1.1"],
        dns_works=True,
    )
    facts.update(overrides)
    return NetworkInfo(**facts)


class TestProcParsing(unittest.TestCase):
    def test_ipv4_listeners_only(self):
        listeners = parse_proc_net_tcp(PROC_TCP)
        self.assertEqual(
            [(lst.port, lst.address, lst.scope) for lst in listeners],
            [(3306, "127.0.0.1", "loopback"), (23, "0.0.0.0", "all")],
        )

    def test_ipv6_listeners(self):
        listeners = parse_proc_net_tcp(PROC_TCP6, ipv6=True)
        self.assertEqual(
            [(lst.port, lst.address, lst.scope) for lst in listeners],
            [(22, "::1", "loopback"), (445, "::", "all")],
        )

    def test_empty_and_header_only(self):
        self.assertEqual(parse_proc_net_tcp(""), [])
        self.assertEqual(parse_proc_net_tcp("  sl  local_address\n"), [])
        self.assertEqual(parse_proc_net_udp(""), [])

    def test_udp_bound_only_not_connected_clients(self):
        listeners = parse_proc_net_udp(PROC_UDP)
        self.assertEqual(
            [(lst.port, lst.address, lst.scope, lst.protocol)
             for lst in listeners],
            [(5353, "0.0.0.0", "all", "udp"),
             (53, "127.0.0.53", "loopback", "udp"),
             (68, "0.0.0.0", "all", "udp")],
        )


class TestProcessOwners(unittest.TestCase):
    def _fake_proc(self, root):
        # One process owning the MySQL socket (inode 11111 from PROC_TCP),
        # one unrelated process, one non-process entry.
        os.makedirs(os.path.join(root, "net"))
        with open(os.path.join(root, "net", "tcp"), "w") as fh:
            fh.write(PROC_TCP)
        for pid, comm, links in (("4242", "mysqld", ["socket:[11111]"]),
                                 ("5555", "browser", ["socket:[424242]"])):
            fd_dir = os.path.join(root, pid, "fd")
            os.makedirs(fd_dir)
            with open(os.path.join(root, pid, "comm"), "w") as fh:
                fh.write(comm + "\n")
            for i, target in enumerate(links):
                os.symlink(target, os.path.join(fd_dir, str(i + 3)))

    def test_map_socket_owners_fake_proc(self):
        with tempfile.TemporaryDirectory() as root:
            self._fake_proc(root)
            owners = map_socket_owners(root, inodes={11111, 22222})
        self.assertEqual(owners, {11111: (4242, "mysqld")})

    def test_collect_attaches_program_name(self):
        with tempfile.TemporaryDirectory() as root:
            self._fake_proc(root)
            listeners, method = collect_listeners(
                proc_dir=os.path.join(root, "net"), system="Linux",
                which=lambda name: None)
        by_port = {lst.port: lst for lst in listeners}
        self.assertEqual(by_port[3306].process, "mysqld")
        self.assertEqual(by_port[3306].pid, 4242)
        # Telnet socket has no visible owner: honest None, not a guess.
        self.assertIsNone(by_port[23].process)
        self.assertIn("/proc", method)

    def test_finding_names_the_program(self):
        findings = build_findings(
            [Listener(8080, "0.0.0.0", "all", process="python3", pid=2210)],
            quiet_network())
        self.assertIn("'python3' (process 2210)", findings[0].explanation)

    def test_finding_pid_only_and_unknown_owner(self):
        findings = build_findings(
            [Listener(445, "0.0.0.0", "all", pid=4),
             Listener(9999, "0.0.0.0", "all")],
            quiet_network())
        self.assertIn("process 4", findings[0].explanation)
        self.assertIn("does not show its name", findings[0].explanation)
        self.assertIn("could not identify", findings[1].explanation)


class TestBindScope(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(classify_bind("127.0.0.1"), "loopback")
        self.assertEqual(classify_bind("127.0.0.53"), "loopback")
        self.assertEqual(classify_bind("::1"), "loopback")
        self.assertEqual(classify_bind("0.0.0.0"), "all")
        self.assertEqual(classify_bind("::"), "all")
        self.assertEqual(classify_bind("192.168.1.42"), "network")
        self.assertEqual(classify_bind("not-an-address"), "network")

    def test_dedupe_prefers_wider_exposure(self):
        listeners = [
            Listener(22, "127.0.0.1", "loopback"),
            Listener(22, "0.0.0.0", "all"),
            Listener(22, "::", "all"),
            Listener(80, "127.0.0.1", "loopback"),
        ]
        result = dedupe_listeners(listeners)
        self.assertEqual([(lst.port, lst.scope) for lst in result],
                         [(22, "all"), (80, "loopback")])


class TestKnowledgeBase(unittest.TestCase):
    def test_required_services_present(self):
        for port in (21, 22, 23, 53, 80, 139, 445, 443, 2375, 3306,
                     3389, 5432, 5900, 6379, 7000, 8008, 8009, 8080,
                     8888, 11434, 25565, 27017):
            self.assertIn(port, SERVICES)

    def test_every_service_is_complete(self):
        for port, info in SERVICES.items():
            self.assertTrue(info.name, port)
            self.assertTrue(info.what, port)
            self.assertTrue(info.why, port)
            self.assertTrue(info.fix, port)
            self.assertIn(info.severity_exposed, ("fix", "check", "ok"), port)

    def test_udp_services_present_and_complete(self):
        for port in (53, 67, 68, 69, 123, 137, 161, 1900, 5353, 5355):
            self.assertIn(port, UDP_SERVICES)
        for port, info in UDP_SERVICES.items():
            self.assertTrue(info.name and info.what and info.why
                            and info.fix, port)
            self.assertIn(info.severity_exposed,
                          ("fix", "check", "ok", "info"), port)

    def test_required_topics_present(self):
        for topic in ("telnet", "smb", "rdp", "ssh", "dns", "router",
                      "vpn", "public-wifi"):
            self.assertIn(topic, TOPICS)

    def test_every_kb_service_has_an_explain_card(self):
        # By topic name and by port number, TCP and UDP alike.
        for port in list(SERVICES) + list(UDP_SERVICES):
            self.assertIsNotNone(lookup_topic(str(port)), port)
        for topic in ("ftp", "http", "https", "mysql", "postgresql",
                      "vnc", "redis", "mongodb", "dev-server", "airplay",
                      "chromecast", "jupyter", "ollama", "minecraft",
                      "docker", "dhcp", "tftp", "ntp", "netbios", "snmp",
                      "ssdp", "mdns", "llmnr", "ports", "loopback",
                      "firewall"):
            self.assertIn(topic, TOPICS)
        for topic, card in TOPICS.items():
            self.assertTrue(card.title and card.what
                            and card.why_it_matters and card.what_to_do,
                            topic)

    def test_topic_lookup_and_aliases(self):
        self.assertIsNotNone(lookup_topic("telnet"))
        self.assertIsNotNone(lookup_topic("TELNET"))
        self.assertIs(lookup_topic("wifi"), TOPICS["public-wifi"])
        self.assertIs(lookup_topic("file-sharing"), TOPICS["smb"])
        self.assertIsNone(lookup_topic("quantum-teleportation"))
        self.assertIs(lookup_topic("23"), TOPICS["telnet"])
        self.assertIs(lookup_topic("5353"), TOPICS["mdns"])
        self.assertIs(lookup_topic("upnp"), TOPICS["ssdp"])
        self.assertIs(lookup_topic("remote desktop"), TOPICS["rdp"])
        self.assertIs(lookup_topic("google cast"), TOPICS["chromecast"])
        self.assertIs(lookup_topic("notebook"), TOPICS["jupyter"])
        self.assertIs(lookup_topic("2375"), TOPICS["docker"])
        self.assertIs(lookup_topic("11434"), TOPICS["ollama"])


class TestFindings(unittest.TestCase):
    def severities_for(self, listeners, network=None):
        findings = build_findings(listeners, network or quiet_network())
        return findings

    def test_exposed_telnet_is_fix(self):
        findings = self.severities_for([Listener(23, "0.0.0.0", "all")])
        self.assertEqual(findings[0].severity, "fix")
        self.assertIn("Telnet", findings[0].title)
        self.assertTrue(findings[0].fix)

    def test_loopback_database_is_ok(self):
        findings = self.severities_for([Listener(3306, "127.0.0.1", "loopback")])
        self.assertEqual(findings[0].severity, "ok")
        self.assertIn("only reachable from this computer", findings[0].title)

    def test_exposed_ssh_is_check_and_https_is_ok(self):
        findings = self.severities_for([
            Listener(22, "0.0.0.0", "all"),
            Listener(443, "0.0.0.0", "all"),
        ])
        self.assertEqual([f.severity for f in findings[:2]], ["check", "ok"])

    def test_student_life_services_by_exposure(self):
        findings = self.severities_for([
            Listener(2375, "0.0.0.0", "all"),
            Listener(8888, "0.0.0.0", "all"),
            Listener(11434, "0.0.0.0", "all"),
            Listener(7000, "0.0.0.0", "all"),
            Listener(8008, "0.0.0.0", "all"),
            Listener(8009, "0.0.0.0", "all"),
            Listener(25565, "0.0.0.0", "all"),
            Listener(11434, "127.0.0.1", "loopback"),
        ])
        self.assertEqual(
            [f.severity for f in findings[:8]],
            ["fix", "fix", "fix", "check", "check", "check", "check",
             "ok"])
        self.assertIn("full control", findings[0].explanation)
        self.assertIn("Jupyter", findings[1].title)
        self.assertIn("Ollama", findings[2].title)

    def test_unknown_exposed_is_check_unknown_loopback_is_info(self):
        findings = self.severities_for([
            Listener(9999, "0.0.0.0", "all"),
            Listener(5173, "127.0.0.1", "loopback"),
        ])
        self.assertEqual([f.severity for f in findings[:2]], ["check", "info"])

    def test_udp_findings_by_service(self):
        findings = self.severities_for([
            Listener(1900, "0.0.0.0", "all", protocol="udp"),
            Listener(5353, "0.0.0.0", "all", protocol="udp"),
            Listener(67, "0.0.0.0", "all", protocol="udp"),
            Listener(53, "127.0.0.53", "loopback", protocol="udp"),
        ])
        self.assertEqual([f.severity for f in findings[:4]],
                         ["check", "info", "fix", "ok"])
        self.assertIn("UDP port 1900", findings[0].title)

    def test_no_listeners_is_ok(self):
        findings = self.severities_for([])
        self.assertEqual(findings[0].severity, "ok")
        self.assertIn("No services are listening", findings[0].title)

    def test_specific_network_bind_counts_as_exposed(self):
        findings = self.severities_for(
            [Listener(445, "192.168.1.42", "network")])
        self.assertEqual(findings[0].severity, "fix")

    def test_gateway_telnet_is_fix_http_is_check(self):
        findings = self.severities_for(
            [], quiet_network(gateway_open_ports=[80, 23]))
        titles = {(f.severity, f.title) for f in findings}
        self.assertTrue(any(sev == "fix" and "Telnet" in t for sev, t in titles))
        self.assertTrue(any(sev == "check" and "HTTP" in t for sev, t in titles))

    def test_gateway_https_only_is_ok_and_none_is_info(self):
        findings = self.severities_for(
            [], quiet_network(gateway_open_ports=[443]))
        self.assertTrue(any(f.severity == "ok" and "HTTPS" in f.title
                            for f in findings))
        findings = self.severities_for([], quiet_network(gateway_open_ports=[]))
        self.assertTrue(any(f.severity == "info" and "No router admin" in f.title
                            for f in findings))

    def test_dns_variants(self):
        cases = [
            (["192.168.1.1"], "info"),    # router-provided
            (["8.8.8.8"], "info"),        # known public (Google)
            (["45.90.28.53"], "check"),   # unfamiliar public
            # (TEST-NET addresses like 203.0.113.53 count as private in
            # Python's ipaddress module, so they cannot be used here.)
            ([], "check"),                # none configured
        ]
        for servers, expected in cases:
            findings = self.severities_for(
                [], quiet_network(dns_servers=servers, dns_works=True))
            dns = [f for f in findings if "DNS" in f.title
                   and "resolution" not in f.title]
            self.assertTrue(dns, servers)
            self.assertEqual(dns[0].severity, expected, servers)

    def test_dns_failure_is_check(self):
        findings = self.severities_for([], quiet_network(dns_works=False))
        self.assertTrue(any(f.severity == "check"
                            and "did not answer" in f.title for f in findings))

    def test_no_network_is_graceful_info(self):
        findings = build_findings([], NetworkInfo())
        self.assertTrue(any("No local network" in f.title for f in findings))

    def test_demo_scenario_counts(self):
        result = demo_scan()
        self.assertTrue(result.demo)
        self.assertEqual(summarize(result.findings),
                         {"fix": 2, "check": 4, "ok": 2, "info": 4})


class TestConfigParsing(unittest.TestCase):
    def test_resolv_conf(self):
        self.assertEqual(parse_resolv_conf(RESOLV_CONF),
                         ["192.168.1.1", "1.1.1.1"])

    def test_route(self):
        gateway, mask = parse_route(PROC_ROUTE)
        self.assertEqual(gateway, "192.168.1.1")
        self.assertEqual(mask, "255.255.255.0")

    def test_route_empty(self):
        self.assertEqual(parse_route(""), (None, None))


if __name__ == "__main__":
    unittest.main()


class TestProcHardening(unittest.TestCase):
    def test_malformed_proc_rows_are_skipped(self):
        text = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr "
            "tm->when retrnsmt   uid  timeout inode\n"
            # Bad hex, bad length, port 0, port too large, negative inode.
            "   0: ZZZZZZZZ:0017 00000000:0000 0A 0 0 0 0 0 111 1 0 0 0\n"
            "   1: 0100:0017 00000000:0000 0A 0 0 0 0 0 111 1 0 0 0\n"
            "   2: 00000000:0000 00000000:0000 0A 0 0 0 0 0 111 1 0 0 0\n"
            "   3: 00000000:1FFFF 00000000:0000 0A 0 0 0 0 0 111 1 0 0 0\n"
            "   4: 00000000:0017 00000000:0000 0A 0 0 0 0 0 -5 1 0 0 0\n"
            "   5: 00000000:0017 00000000:0000 0A 0 0 0 0 0 111 1 0 0 0\n"
        )
        self.assertEqual([lst.port for lst in parse_proc_net_tcp(text)], [23])


class TestDnsSecondSignal(unittest.TestCase):
    def _packet(self, answers, questions=1):
        import struct as _struct
        header = _struct.pack(">HHHHHH", 0xD05E, 0x8180, questions,
                              len(answers), 0, 0)
        body = b""
        for _ in range(questions):
            body += b"\x07example\x03com\x00" + _struct.pack(">HH", 1, 1)
        for answer in answers:
            # Compressed name pointer back to the question.
            body += b"\xc0\x0c" + _struct.pack(">HHIH", 1, 1, 300, 4)
            body += bytes(int(part) for part in answer.split("."))
        return header + body

    def test_parse_answers_with_compression(self):
        from dormshield.checks import parse_dns_answers
        packet = self._packet(["93.184.216.34", "93.184.216.35"])
        self.assertEqual(parse_dns_answers(packet),
                         ["93.184.216.34", "93.184.216.35"])

    def test_parse_answers_malformed(self):
        from dormshield.checks import parse_dns_answers
        self.assertIsNone(parse_dns_answers(b""))
        self.assertIsNone(parse_dns_answers(b"\x00" * 11))
        self.assertIsNone(parse_dns_answers(self._packet([])[:20]))
        # Pointer loop must not hang or crash.
        import struct as _struct
        loop = _struct.pack(">HHHHHH", 1, 0x8180, 0, 1, 0, 0) + \
            b"\xc0\x0c" + _struct.pack(">HHIH", 1, 1, 0, 4) + b"\x01\x02\x03\x04"
        self.assertIsNone(parse_dns_answers(loop))

    def test_compare_answers(self):
        from dormshield.checks import compare_dns_answers
        self.assertEqual(compare_dns_answers(["1.2.3.4"], ["1.2.3.4",
                                                            "5.6.7.8"]),
                         "agree")
        self.assertEqual(compare_dns_answers(["1.2.3.4"], ["5.6.7.8"]),
                         "differ")
        self.assertEqual(compare_dns_answers(None, ["5.6.7.8"]),
                         "unavailable")
        self.assertEqual(compare_dns_answers([], []), "unavailable")

    def test_collect_network_second_signal_with_fake_query(self):
        from dormshield.checks import collect_network
        answers = {"192.168.1.1": ["93.184.216.34"],
                   "1.1.1.1": ["93.184.216.34"]}
        with tempfile.TemporaryDirectory() as tmp:
            resolv = os.path.join(tmp, "resolv.conf")
            with open(resolv, "w") as fh:
                fh.write("nameserver 192.168.1.1\n")
            net = collect_network(proc_dir=tmp, resolv_conf=resolv,
                                  dns_query=lambda server: answers[server])
        self.assertTrue(net.dns_works)
        self.assertEqual(net.dns_comparison, "agree")
        self.assertEqual(net.dns_public_server, "1.1.1.1")

    def test_differing_dns_is_hedged_check(self):
        findings = build_findings([], quiet_network(
            dns_comparison="differ", dns_public_server="1.1.1.1"))
        differ = [f for f in findings if "differ" in f.title]
        self.assertEqual(len(differ), 1)
        self.assertEqual(differ[0].severity, "check")
        self.assertIn("CDN", differ[0].explanation)
        self.assertEqual(differ[0].key, "dns:comparison")


class TestDemoScenarios(unittest.TestCase):
    def test_three_scenarios_distinct_postures(self):
        from dormshield.demo import DEMO_SCENARIOS
        self.assertEqual(sorted(DEMO_SCENARIOS),
                         ["dorm", "iot", "locked"])
        dorm = summarize(demo_scan("dorm").findings)
        iot = summarize(demo_scan("iot").findings)
        locked = summarize(demo_scan("locked").findings)
        self.assertEqual(dorm, {"fix": 2, "check": 4, "ok": 2, "info": 4})
        self.assertGreater(iot["fix"], dorm["fix"])
        self.assertEqual(locked["fix"], 0)
        self.assertEqual(locked["check"], 0)
        for scenario in DEMO_SCENARIOS:
            self.assertTrue(demo_scan(scenario).demo)
            self.assertEqual(demo_scan(scenario).scenario, scenario)

    def test_unknown_scenario_rejected(self):
        with self.assertRaises(ValueError):
            demo_scan("spaceship")
