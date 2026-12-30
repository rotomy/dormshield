"""Demo mode: a clearly-labelled SAMPLE dorm scenario.

The fictional facts below flow through the exact same findings and report
pipeline as a real scan, so screenshots and the demo video always have
interesting findings to walk through - even on a well-configured machine.
Every report format marks demo output as SAMPLE DATA.
"""

from .checks import Listener, NetworkInfo, ScanResult, build_findings


def demo_scan():
    """Build the sample scenario: a typical first-semester dorm laptop."""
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
    listeners.sort(key=lambda lst: lst.port)
    network = NetworkInfo(
        own_ip="192.168.1.42",
        subnet="192.168.1.0/24",
        subnet_is_guess=False,
        gateway="192.168.1.1",
        gateway_source="routing table",
        gateway_open_ports=[80],  # admin page over plain HTTP only
        dns_servers=["8.8.8.8"],
        dns_works=True,
    )
    return ScanResult(
        listeners=listeners,
        network=network,
        findings=build_findings(listeners, network),
        demo=True,
        method="sample data (no real machine was checked)",
    )
