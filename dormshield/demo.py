"""Demo mode: clearly-labelled SAMPLE scenarios.

The fictional facts below flow through the exact same findings and report
pipeline as a real scan, so screenshots and the demo video always have
interesting findings to walk through - even on a well-configured machine.
Every report format marks demo output as SAMPLE DATA.

Three scenarios (Smart R1 decision 5), because one curated example
proves little:
  dorm    a typical first-semester dorm laptop (the original)
  iot     an IoT-heavy apartment: NAS, TV casting, smart-home hub,
          an unfamiliar DNS resolver, a router with Telnet on
  locked  a locked-down dorm laptop: everything loopback or normal,
          HTTPS-only router, well-known DNS - the "quiet" end state
"""

from .checks import (
    FirewallInfo,
    Listener,
    NetworkInfo,
    ScanResult,
    build_findings,
)

DEMO_SCENARIOS = {
    "dorm": "a typical first-semester dorm laptop",
    "iot": "an IoT-heavy apartment with a NAS and smart TV",
    "locked": "a locked-down dorm laptop (the quiet end state)",
}


def _dorm():
    listeners = [
        # Telnet left on from some old tutorial - the headline problem.
        Listener(23, "0.0.0.0", "all", process="inetd", pid=812),
        # SSH reachable from the whole floor; fine if the password is strong.
        Listener(22, "0.0.0.0", "all", process="sshd", pid=901),
        # File sharing on for a roommate, visible to everyone.
        Listener(445, "0.0.0.0", "all", process="smbd", pid=1044),
        # A class-project dev server, bound wide open by default.
        Listener(8080, "0.0.0.0", "all", process="python3", pid=2210),
        # A database done right: loopback only.
        Listener(3306, "127.0.0.1", "loopback", process="mysqld", pid=1313),
        # An unrecognised loopback service - normal, informational.
        Listener(5173, "127.0.0.1", "loopback", process="node", pid=2401),
        # UPnP discovery announcing the laptop to the whole floor (UDP).
        Listener(1900, "0.0.0.0", "all", protocol="udp", process="upnpd", pid=640),
        # mDNS/Bonjour - normal Apple device discovery (UDP).
        Listener(5353, "0.0.0.0", "all", protocol="udp", process="mDNSResponder", pid=321),
    ]
    network = NetworkInfo(
        own_ip="192.168.1.42",
        subnet="192.168.1.0/24",
        subnet_is_guess=False,
        gateway="192.168.1.1",
        gateway_source="routing table",
        gateway_open_ports=[80],  # admin page over plain HTTP only
        dns_servers=["8.8.8.8"],
        dns_works=True,
        dns_public_server="1.1.1.1",
        dns_answers=["93.184.216.34"],
        dns_public_answers=["93.184.216.34"],
        dns_comparison="agree",
    )
    firewall = FirewallInfo(
        state="on", source="sample data",
        detail="Sample scenario: the operating system reports the "
               "host firewall is enabled.",
        confidence="direct",
    )
    return listeners, network, firewall


def _iot():
    listeners = [
        # NAS file sharing visible to the whole apartment network.
        Listener(445, "0.0.0.0", "all", process="smbd", pid=1102),
        Listener(139, "0.0.0.0", "all", process="nmbd", pid=1103),
        # TV casting and AirPlay receivers visible to the apartment.
        Listener(8008, "0.0.0.0", "all", process="castd", pid=1200),
        Listener(7000, "0.0.0.0", "all", process="AirPlayXPCHelper", pid=1201),
        # Media server admin/dev port, bound wide open.
        Listener(8080, "0.0.0.0", "all", process="plexmediaserver", pid=1300),
        # Smart-home hub chatter: SSDP + SNMP + mDNS over UDP.
        Listener(1900, "0.0.0.0", "all", protocol="udp", process="upnpd", pid=640),
        Listener(161, "0.0.0.0", "all", protocol="udp", process="snmpd", pid=641),
        Listener(5353, "0.0.0.0", "all", protocol="udp", process="mDNSResponder", pid=321),
        # A database done right, even here.
        Listener(5432, "127.0.0.1", "loopback", process="postgres", pid=1400),
    ]
    network = NetworkInfo(
        own_ip="192.168.0.57",
        subnet="192.168.0.0/24",
        subnet_is_guess=False,
        gateway="192.168.0.1",
        gateway_source="routing table",
        gateway_open_ports=[80, 23],  # HTTP admin + Telnet on the router
        dns_servers=["45.90.28.53"],  # unfamiliar public resolver
        dns_works=True,
        dns_public_server="1.1.1.1",
        dns_answers=["203.0.113.9"],
        dns_public_answers=["93.184.216.34"],
        dns_comparison="differ",
    )
    firewall = FirewallInfo(
        state="off", source="sample data",
        detail="Sample scenario: Windows reports every firewall "
               "profile is off.",
        profiles={"Domain": "off", "Private": "off", "Public": "off"},
        confidence="direct",
    )
    return listeners, network, firewall


def _locked():
    listeners = [
        # Everything deliberate: database and dev server on loopback,
        # normal Apple discovery, nothing offered to the floor.
        Listener(3306, "127.0.0.1", "loopback", process="mysqld", pid=1313),
        Listener(8080, "127.0.0.1", "loopback", process="python3", pid=2210),
        Listener(5353, "0.0.0.0", "all", protocol="udp", process="mDNSResponder", pid=321),
        Listener(68, "0.0.0.0", "all", protocol="udp", process="dhcpcd", pid=300),
    ]
    network = NetworkInfo(
        own_ip="10.20.30.42",
        subnet="10.20.30.0/24",
        subnet_is_guess=False,
        gateway="10.20.30.1",
        gateway_source="routing table",
        gateway_open_ports=[443],  # HTTPS-only admin
        dns_servers=["1.1.1.1"],
        dns_works=True,
        dns_public_server="8.8.8.8",
        dns_answers=["93.184.216.34"],
        dns_public_answers=["93.184.216.34"],
        dns_comparison="agree",
    )
    firewall = FirewallInfo(
        state="on", source="sample data",
        detail="Sample scenario: the operating system reports the "
               "host firewall is enabled.",
        confidence="direct",
    )
    return listeners, network, firewall


_BUILDERS = {"dorm": _dorm, "iot": _iot, "locked": _locked}


def demo_scan(scenario="dorm"):
    """Build one sample scenario through the real findings pipeline."""
    if scenario not in _BUILDERS:
        raise ValueError("unknown demo scenario: {!r} (choose from {})".format(
            scenario, ", ".join(sorted(_BUILDERS))))
    listeners, network, firewall = _BUILDERS[scenario]()
    listeners.sort(key=lambda lst: (lst.port, lst.protocol))
    return ScanResult(
        listeners=listeners,
        network=network,
        findings=build_findings(listeners, network, firewall),
        demo=True,
        method="sample data (no real machine was checked)",
        scenario=scenario,
        firewall=firewall,
    )
