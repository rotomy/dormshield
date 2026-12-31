"""DormShield checks: collect facts about your own machine and network,
then turn them into plain-English findings.

Ethical boundary, by design: DormShield only ever looks at
  * services listening on YOUR computer,
  * YOUR router/gateway (a handful of well-known admin ports),
  * YOUR DNS settings.
It never scans other people's devices.

Collection and judgement are separate steps. ``collect_*`` functions gather
raw facts; ``build_findings`` turns facts into findings. The demo mode feeds
fictional facts through the exact same ``build_findings`` pipeline.
"""

import ipaddress
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
from dataclasses import dataclass, field, replace

from .knowledge import SERVICES, UDP_SERVICES

# Ports DormShield probes on 127.0.0.1 when /proc is unavailable (for example
# on macOS), and the admin ports it probes on your own gateway.
COMMON_PORTS = sorted(SERVICES.keys())
GATEWAY_PORTS = [80, 443, 8080, 23]
SOCKET_TIMEOUT = 0.6  # seconds; keeps a full scan to a few seconds

# Well-known public DNS resolvers, so the report can name who runs yours.
KNOWN_RESOLVERS = {
    "1.1.1.1": "Cloudflare",
    "1.0.0.1": "Cloudflare",
    "8.8.8.8": "Google",
    "8.8.4.4": "Google",
    "9.9.9.9": "Quad9",
    "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS",
    "208.67.220.220": "OpenDNS",
}


@dataclass(frozen=True)
class Listener:
    """One service listening on this computer."""

    port: int
    address: str  # bind address as text, e.g. "127.0.0.1" or "0.0.0.0"
    scope: str  # "loopback", "all", or "network"
    protocol: str = "tcp"  # "tcp" or "udp"
    process: str = None  # program name when the OS tells us, else None
    pid: int = None  # process id when known, else None


@dataclass
class NetworkInfo:
    """Facts about your own connection: address, gateway, DNS."""

    own_ip: str = None
    subnet: str = None  # e.g. "192.168.1.0/24"
    subnet_is_guess: bool = False
    gateway: str = None
    gateway_source: str = None  # "routing table" or "guess"
    gateway_open_ports: list = field(default_factory=list)  # None = not probed
    dns_servers: list = field(default_factory=list)
    dns_works: bool = None  # True / False / None = could not test
    # Second-signal DNS comparison (Smart R1 decision 8): the same test
    # name asked of the configured resolver and a well-known public one.
    dns_public_server: str = None
    dns_answers: list = field(default_factory=list)
    dns_public_answers: list = field(default_factory=list)
    # "agree" / "differ" / "unavailable" / None = not compared
    dns_comparison: str = None


@dataclass
class FirewallInfo:
    """Best available evidence about this computer's host firewall.

    ``state`` is "on", "off", "partial", or "unknown". ``confidence``
    is "direct" when the operating system reported its own state,
    "best-effort" when only some Linux firewall tools could be checked,
    and "unknown" when DormShield could not verify anything. The
    distinction matters: "no active firewall detected" on Linux is not
    proof that nftables or a custom packet filter is absent.
    """

    state: str = "unknown"
    source: str = ""
    detail: str = ""
    profiles: dict = field(default_factory=dict)
    confidence: str = "unknown"


@dataclass(frozen=True)
class Finding:
    """One thing DormShield noticed, explained for a beginner."""

    severity: str  # "fix", "check", "ok", or "info"
    title: str
    explanation: str
    fix: str = ""  # concrete next step; empty when nothing to do
    # Stable identity across scans ("listener:tcp:23", "gateway:http"),
    # so verify/diff/community can track the same item over time even
    # when its wording or severity changes.
    key: str = ""


@dataclass
class ScanResult:
    """Everything one scan produced, ready for any report format."""

    listeners: list
    network: NetworkInfo
    findings: list
    demo: bool = False
    method: str = ""  # how listeners were found, in plain words
    platform: str = ""  # OS the scan ran on ("Darwin", "Linux", ...)
    scenario: str = ""  # demo scenario name, when demo is True
    firewall: FirewallInfo = None


# --------------------------------------------------------------------------
# Bind scope: the core teaching moment.
# --------------------------------------------------------------------------

def classify_bind(address):
    """Classify a bind address: who can reach a service bound to it?

    "loopback" - only this computer (127.0.0.1, ::1)
    "all"      - every network interface (0.0.0.0, ::), so the whole dorm
    "network"  - one specific network address, so the dorm can reach it too
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "network"
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "all"
    return "network"


SCOPE_PLAIN = {
    "loopback": "only this computer can reach it",
    "all": "everyone on your dorm network can reach it",
    "network": "everyone on your dorm network can reach it",
}


# --------------------------------------------------------------------------
# Reading listening services from /proc (Linux, no privileges needed).
# --------------------------------------------------------------------------

def _hex_ipv4(hex_ip):
    """Decode a /proc/net/tcp IPv4 address (little-endian hex)."""
    if len(hex_ip) != 8:
        raise ValueError("bad IPv4 hex length")
    raw = bytes.fromhex(hex_ip)
    return str(ipaddress.IPv4Address(raw[::-1]))


def _hex_ipv6(hex_ip):
    """Decode a /proc/net/tcp6 IPv6 address (four little-endian words)."""
    if len(hex_ip) != 32:
        raise ValueError("bad IPv6 hex length")
    raw = b"".join(bytes.fromhex(hex_ip[i:i + 8])[::-1] for i in range(0, 32, 8))
    return str(ipaddress.IPv6Address(raw))


def _parse_proc_net_rows(text, ipv6=False, protocol="tcp"):
    """Parse /proc/net/{tcp,tcp6,udp,udp6} into (Listener, inode) rows.

    TCP: only state 0A (LISTEN) counts. UDP has no listen state; a bound
    socket waiting for packets shows state 07 with no remote peer, while
    a connected client socket shows a real remote address - only the
    waiting kind is a door other devices can knock on. The inode lets us
    find which program owns the socket (see map_socket_owners).
    Malformed lines are skipped, never fatal.
    """
    rows = []
    for line in text.splitlines()[1:]:  # first line is a header
        parts = line.split()
        if len(parts) < 10:
            continue
        local, remote, state = parts[1], parts[2], parts[3]
        if protocol == "tcp":
            if state != "0A":
                continue
        else:
            if state != "07" or not remote.endswith(":0000"):
                continue
        hex_ip, _, hex_port = local.partition(":")
        # Strict shapes: /proc writes exactly 4 hex digits of port and a
        # decimal inode. Loose int() parsing would accept "19" (a
        # truncated 14E9), "+1A", or "1_0" and invent a listener the
        # kernel never reported. (Found by the parser fuzz tests.)
        if len(hex_port) != 4 or not all(
                c in "0123456789abcdefABCDEF" for c in hex_port):
            continue
        if not parts[9].isascii() or not parts[9].isdigit():
            continue
        try:
            port = int(hex_port, 16)
            address = _hex_ipv6(hex_ip) if ipv6 else _hex_ipv4(hex_ip)
            inode = int(parts[9])
        except ValueError:
            continue
        if not 0 < port < 65536 or inode < 0:
            continue
        rows.append((Listener(port, address, classify_bind(address),
                              protocol=protocol), inode))
    return rows


def parse_proc_net_tcp(text, ipv6=False):
    """Parse /proc/net/tcp (or tcp6) contents into listening services."""
    return [lst for lst, _ in _parse_proc_net_rows(text, ipv6, "tcp")]


def parse_proc_net_udp(text, ipv6=False):
    """Parse /proc/net/udp (or udp6) contents into bound UDP services."""
    return [lst for lst, _ in _parse_proc_net_rows(text, ipv6, "udp")]


def map_socket_owners(proc_root="/proc", inodes=None):
    """Map socket inodes to (pid, program name) on Linux, best effort.

    Walks /proc/<pid>/fd looking for socket:[inode] links. No sudo:
    other users' processes simply stay unidentified, and the report
    says so instead of guessing. Program names come from
    /proc/<pid>/comm, which the kernel truncates to 15 characters.
    """
    owners = {}
    wanted = set(inodes) if inodes is not None else None
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return owners
    for entry in entries:
        if not entry.isdigit():
            continue
        fd_dir = os.path.join(proc_root, entry, "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue  # another user's process, or it just exited
        matched = []
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                try:
                    inode = int(target[8:-1])
                except ValueError:
                    continue
                if wanted is None or inode in wanted:
                    matched.append(inode)
        if not matched:
            continue
        try:
            with open(os.path.join(proc_root, entry, "comm"),
                      encoding="utf-8", errors="replace") as fh:
                process = fh.read().strip() or None
        except OSError:
            process = None
        for inode in matched:
            owners.setdefault(inode, (int(entry), process))
        if wanted is not None and wanted.issubset(owners):
            break
    return owners


def dedupe_listeners(listeners):
    """Collapse duplicates: same protocol+port+scope over IPv4 and IPv6 is
    one door. If a port listens on both loopback and all interfaces, the
    wider exposure wins - that is the one that matters. Between equals,
    prefer the entry that names its program."""
    rank = {"loopback": 0, "network": 1, "all": 2}
    best = {}
    for lst in listeners:
        key = (lst.protocol, lst.port)
        current = best.get(key)
        if current is None or rank[lst.scope] > rank[current.scope] or (
                rank[lst.scope] == rank[current.scope]
                and current.process is None and lst.process is not None):
            best[key] = lst
    return [best[key] for key in sorted(best, key=lambda k: (k[1], k[0]))]


def probe_ports(host, ports, timeout=SOCKET_TIMEOUT):
    """Return which of ``ports`` accept a TCP connection on ``host``.

    Used only for 127.0.0.1 (your own computer) and your own gateway.
    """
    open_ports = []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                open_ports.append(port)
        except OSError:
            pass  # refused or timed out: not open, which is fine
    return open_ports


# --------------------------------------------------------------------------
# Reading listening services from lsof (macOS) and netstat (Windows).
# These parsers are pure text-in, listeners-out, so they are unit-tested
# against recorded sample output even on a Linux build machine.
# --------------------------------------------------------------------------

# Service names appear when lsof/netstat run without numeric flags
# (or in field-test captures from other tools). Map the common ones so a
# name is still a door DormShield can explain, not a skipped row.
SERVICE_NAME_PORTS = {
    "ftp": 21, "ssh": 22, "telnet": 23, "domain": 53, "http": 80,
    "https": 443, "microsoft-ds": 445, "mysql": 3306,
    "ms-wbt-server": 3389, "postgresql": 5432, "vnc": 5900,
    "redis": 6379, "http-proxy": 8080, "mongodb": 27017,
    "docker": 2375, "airplay": 7000, "chromecast": 8008,
    "jupyter": 8888, "ollama": 11434, "minecraft": 25565,
    "bootps": 67, "bootpc": 68, "tftp": 69, "ntp": 123,
    "netbios-ns": 137, "snmp": 161, "ssdp": 1900, "mdns": 5353,
    "llmnr": 5355,
}


def _split_host_port(name, ipv6_hint=False):
    """Split an lsof/netstat NAME field into (address, port) or None.

    Handles "*", "127.0.0.1:3306", "[::1]:22", "[fe80::1%en0]:5353".
    A bare "*" address means all interfaces: 0.0.0.0, or :: for IPv6 rows.
    """
    if "->" in name:  # a connected socket, not a listening door
        return None
    if name.startswith("["):
        close = name.find("]")
        if close < 0 or name[close + 1:close + 2] != ":":
            return None
        address, port_text = name[1:close], name[close + 2:]
        address = address.split("%", 1)[0]  # drop zone id like %en0
    else:
        address, sep, port_text = name.rpartition(":")
        if not sep:
            return None
    if address == "*":
        address = "::" if ipv6_hint else "0.0.0.0"
    elif address.lower() == "localhost":
        address = "127.0.0.1"
    # DormShield always asks the OS for numeric output (lsof -nP,
    # netstat -ano), so a real row's address is an IP literal. Anything
    # else - a mutated 999.999.999.999, a stray hostname - is not a
    # door we can honestly report, so the row is skipped, never
    # dressed up as a listener. (Found by the parser fuzz tests.)
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return None
    if port_text.isascii() and port_text.isdigit():
        port = int(port_text)
    else:
        # Not plain digits: only a known service name counts. Loose
        # int() parsing would accept "19_0" as port 190 and invent a
        # listener. (Found by the parser fuzz tests.)
        port = SERVICE_NAME_PORTS.get(port_text.lower())
        if port is None:
            return None
    if not 0 < port < 65536:
        return None
    return address, port


def parse_lsof(text):
    """Parse `lsof -nP -iTCP -sTCP:LISTEN` (or `-iUDP`) output.

    lsof helpfully names the program holding each door. Command names may
    be truncated by lsof itself (for example "ControlCe" for Control
    Center); DormShield shows what lsof reported, nothing invented.
    Connected sockets (NAME contains "->") and non-LISTEN TCP rows are
    skipped. Malformed lines are skipped, never fatal.
    """
    listeners = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 9 or parts[0] == "COMMAND":
            continue
        command, pid_text = parts[0], parts[1]
        # Columns: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME [STATE]
        node_index = None
        for i, token in enumerate(parts):
            if token in ("TCP", "UDP"):
                node_index = i
                break
        if node_index is None or node_index + 1 >= len(parts):
            continue
        protocol = parts[node_index].lower()
        name = parts[node_index + 1]
        state = ""
        if node_index + 2 < len(parts):
            state = parts[node_index + 2].strip("()")
        if protocol == "tcp" and state in (
                "ESTABLISHED", "SYN_SENT", "SYN_RECEIVED", "FIN_WAIT_1",
                "FIN_WAIT_2", "TIME_WAIT", "CLOSE_WAIT", "CLOSING",
                "LAST_ACK", "CLOSED"):
            continue
        # A TCP row with no "->" peer is a listening door even when the
        # state word is localized or missing (field-test hardening).
        parsed = _split_host_port(name, ipv6_hint="IPv6" in parts)
        if parsed is None:
            continue
        address, port = parsed
        pid = int(pid_text) if pid_text.isascii() \
            and pid_text.isdigit() else None
        listeners.append(Listener(port, address, classify_bind(address),
                                  protocol=protocol, process=command,
                                  pid=pid))
    return listeners


def parse_netstat(text):
    """Parse Windows `netstat -ano` output.

    TCP rows count only in LISTENING state; UDP rows count only when the
    foreign address is *:* (bound and waiting, not a client socket).
    netstat gives a process id but no program name, so ``process`` stays
    None and the report says so honestly.
    """
    listeners = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() not in ("TCP", "UDP"):
            continue
        protocol = parts[0].lower()
        local, foreign = parts[1], parts[2]
        if protocol == "tcp":
            if len(parts) < 5:
                continue
            # LISTENING is localized on some Windows installs; a wildcard
            # foreign address is the locale-proof sign of a listener.
            if parts[3] != "LISTENING" and foreign not in (
                    "0.0.0.0:0", "[::]:0", "*:*"):
                continue
            pid_text = parts[4]
        else:
            if foreign not in ("*:*", "[::]:*"):
                continue
            pid_text = parts[3]
        parsed = _split_host_port(local, ipv6_hint=local.startswith("["))
        if parsed is None:
            continue
        address, port = parsed
        pid = int(pid_text) if pid_text.isascii() \
            and pid_text.isdigit() else None
        listeners.append(Listener(port, address, classify_bind(address),
                                  protocol=protocol, pid=pid))
    return listeners


def _run_command(command):
    """Run a read-only OS query; return its stdout, or None if it failed.

    Only ever used for lsof/netstat listings of this computer's own
    sockets. A short timeout keeps a stuck tool from hanging the scan.
    """
    try:
        proc = subprocess.run(command, capture_output=True, text=True,
                              errors="replace", timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 and not proc.stdout:
        return None
    return proc.stdout


def collect_listeners(proc_dir="/proc/net", system=None, runner=None,
                      which=None):
    """Find listening services on this computer, TCP and UDP.

    Preference order, best evidence first:
      1. /proc (Linux): instant, sees every port, no privileges.
      2. lsof (macOS): real bind scope plus the program name per door.
      3. netstat -ano (Windows): real bind scope plus process ids.
      4. Probing common ports on 127.0.0.1: loopback only, so it
         understates exposure - the method string says so plainly.
    Returns (listeners, method_in_plain_words).
    """
    system = system or platform.system()
    runner = runner or _run_command
    which = which or shutil.which

    rows = []
    read_any = False
    for name, ipv6, protocol in (("tcp", False, "tcp"), ("tcp6", True, "tcp"),
                                 ("udp", False, "udp"), ("udp6", True, "udp")):
        path = os.path.join(proc_dir, name)
        try:
            with open(path, "r", encoding="ascii", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        read_any = True
        rows.extend(_parse_proc_net_rows(text, ipv6, protocol))
    if read_any:
        owners = map_socket_owners(
            os.path.dirname(os.path.abspath(proc_dir)),
            inodes={inode for _, inode in rows})
        found = []
        for lst, inode in rows:
            pid, process = owners.get(inode, (None, None))
            if pid is not None:
                lst = replace(lst, pid=pid, process=process)
            found.append(lst)
        return dedupe_listeners(found), (
            "read from the operating system (/proc), TCP and UDP")

    if system == "Darwin" or which("lsof"):
        output = runner(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        if output:
            listeners = parse_lsof(output)
            udp_output = runner(["lsof", "-nP", "-iUDP"])
            if udp_output:
                listeners.extend(parse_lsof(udp_output))
                method = ("read from the operating system (lsof), TCP and "
                          "UDP, so bind scope and program names are real")
            else:
                method = ("read from the operating system (lsof), TCP only; "
                          "UDP services could not be read")
            return dedupe_listeners(listeners), method

    if system == "Windows":
        output = runner(["netstat", "-ano"])
        if output:
            return dedupe_listeners(parse_netstat(output)), (
                "read from the operating system (netstat), TCP and UDP, so "
                "bind scope is real; program names are not shown by netstat"
            )

    open_ports = probe_ports("127.0.0.1", COMMON_PORTS)
    listeners = [Listener(p, "127.0.0.1", "loopback") for p in open_ports]
    return listeners, (
        "probed common ports on 127.0.0.1 only (no /proc, lsof, or netstat "
        "available on this system), so network-facing services may be missed"
    )


# --------------------------------------------------------------------------
# Host firewall state: direct OS evidence where available, honest
# "unknown" where it is not. These parsers are fixture-tested for
# macOS/Windows; the field-test kit captures the real command output.
# --------------------------------------------------------------------------

MACOS_FIREWALL_COMMAND = [
    "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate",
]
WINDOWS_FIREWALL_COMMAND = [
    "netsh", "advfirewall", "show", "allprofiles", "state",
]


def parse_macos_firewall_state(text):
    """Parse socketfilterfw --getglobalstate output into FirewallInfo."""
    if not text:
        return None
    lowered = text.lower()
    state_match = re.search(r"state\s*=\s*([012])", lowered)
    numeric = state_match.group(1) if state_match else None
    if numeric == "2" or "block all" in lowered:
        return FirewallInfo(
            state="on",
            source="macOS socketfilterfw",
            detail="macOS reports the firewall is set to block all "
                   "non-essential incoming connections.",
            confidence="direct",
        )
    if numeric == "1" or "firewall is enabled" in lowered:
        return FirewallInfo(
            state="on",
            source="macOS socketfilterfw",
            detail="macOS reports the application firewall is enabled. "
                   "DormShield does not inspect every allowed app.",
            confidence="direct",
        )
    if numeric == "0" or "firewall is disabled" in lowered:
        return FirewallInfo(
            state="off",
            source="macOS socketfilterfw",
            detail="macOS reports the application firewall is disabled.",
            confidence="direct",
        )
    return None


def parse_windows_firewall_profiles(text):
    """Parse netsh advfirewall profile State lines into {profile: state}.

    Only explicit ON/OFF values count. Localized or malformed output
    yields fewer profiles, never an invented state.
    """
    profiles = {}
    current = None
    if not text:
        return profiles
    for raw_line in text.splitlines():
        line = raw_line.strip()
        lowered = line.lower()
        for profile in ("domain", "private", "public"):
            if lowered.startswith(profile + " profile"):
                current = profile.title()
                break
        if current and lowered.startswith("state"):
            value = line.split(None, 1)[-1].strip().upper() \
                if len(line.split(None, 1)) > 1 else ""
            if value in ("ON", "OFF"):
                profiles[current] = value.lower()
    return profiles


def _windows_firewall_info(text):
    profiles = parse_windows_firewall_profiles(text)
    if not profiles:
        return None
    states = set(profiles.values())
    if states == {"on"}:
        state = "on"
    elif states == {"off"}:
        state = "off"
    else:
        state = "partial"
    return FirewallInfo(
        state=state,
        source="Windows netsh advfirewall",
        detail="Windows reported these firewall profile states. "
               "DormShield does not determine which profile this "
               "network is using.",
        profiles=profiles,
        confidence="direct",
    )


def parse_ufw_status(text):
    """Return "on"/"off" from `ufw status`, or None if unreadable."""
    if not text:
        return None
    match = re.search(r"(?im)^\s*status:\s*(active|inactive)\b", text)
    if not match:
        return None
    return "on" if match.group(1).lower() == "active" else "off"


def parse_ufw_config(text):
    """Return the ENABLED setting from /etc/ufw/ufw.conf, or None."""
    if not text:
        return None
    match = re.search(
        r"(?im)^\s*enabled\s*=\s*[\"']?(yes|no|true|false|1|0)[\"']?\s*$",
        text)
    if not match:
        return None
    return match.group(1).lower() in ("yes", "true", "1")


def parse_firewalld_state(text):
    """Return "on"/"off" from `firewall-cmd --state`, or None."""
    if not text:
        return None
    lowered = " ".join(text.lower().split())
    if "not running" in lowered:
        return "off"
    if re.search(r"\brunning\b", lowered):
        return "on"
    return None


def _read_text_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def collect_firewall(system=None, runner=None, which=None, read_text=None):
    """Collect host-firewall evidence without sudo. Never raises for
    expected conditions; unreadable evidence becomes state "unknown".
    """
    system = system or platform.system()
    runner = runner or _run_command
    which = which or shutil.which
    read_text = read_text or _read_text_file

    if system == "Darwin":
        info = parse_macos_firewall_state(
            runner(MACOS_FIREWALL_COMMAND))
        if info is not None:
            return info
        return FirewallInfo(
            source="macOS socketfilterfw",
            detail="DormShield could not read a recognisable firewall "
                   "state from socketfilterfw on this Mac.",
        )

    if system == "Windows":
        info = _windows_firewall_info(runner(WINDOWS_FIREWALL_COMMAND))
        if info is not None:
            return info
        return FirewallInfo(
            source="Windows netsh advfirewall",
            detail="DormShield could not read recognisable Domain, "
                   "Private, or Public profile states from netsh.",
        )

    if system == "Linux":
        active = []
        inactive = []
        if which("firewall-cmd"):
            state = parse_firewalld_state(
                runner(["firewall-cmd", "--state"]))
            if state == "on":
                active.append("firewalld")
            elif state == "off":
                inactive.append("firewalld")
        if which("ufw"):
            state = parse_ufw_status(runner(["ufw", "status"]))
            if state == "on":
                active.append("ufw")
            elif state == "off":
                inactive.append("ufw")
        configured = parse_ufw_config(read_text("/etc/ufw/ufw.conf"))
        if active:
            return FirewallInfo(
                state="on",
                source="Linux " + " and ".join(active),
                detail="{} reports an active host firewall. DormShield "
                       "does not inspect every rule or allowed "
                       "program.".format(" and ".join(active)),
                confidence="direct",
            )
        if inactive:
            return FirewallInfo(
                state="off",
                source="Linux " + " and ".join(inactive),
                detail="{} reports inactive. DormShield checked ufw "
                       "and firewalld evidence only; nftables, "
                       "iptables, or a custom packet filter could "
                       "still be active, so this is not proof that "
                       "no filtering exists.".format(
                           " and ".join(inactive)),
                confidence="best-effort",
            )
        if configured:
            return FirewallInfo(
                source="/etc/ufw/ufw.conf",
                detail="ufw is configured as enabled, but DormShield "
                       "could not verify that it is currently active "
                       "without more access. Configuration alone is "
                       "not treated as proof.",
            )
        return FirewallInfo(
            source="Linux ufw/firewalld checks",
            detail="DormShield found no readable ufw or firewalld "
                   "evidence. A custom nftables or iptables setup "
                   "could still be filtering traffic.",
        )

    return FirewallInfo(
        source="{} firewall checks".format(system or "this system"),
        detail="DormShield does not know how to read the host "
               "firewall state on this operating system yet.",
    )


# --------------------------------------------------------------------------
# Your own network basics: address, gateway, DNS.
# --------------------------------------------------------------------------

def parse_resolv_conf(text):
    """Extract nameserver addresses from /etc/resolv.conf contents."""
    servers = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
    return servers


def parse_route(text):
    """Parse /proc/net/route contents.

    Returns (gateway, subnet_mask) as dotted strings, either possibly None.
    The default route (destination 00000000) names the gateway; the local
    subnet route (gateway 00000000) names the mask.
    """
    gateway = None
    mask = None
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 8:
            continue
        destination, gw, netmask = parts[1], parts[2], parts[7]
        try:
            if destination == "00000000" and gw != "00000000" and gateway is None:
                gateway = _hex_ipv4(gw)
            elif gw == "00000000" and destination != "00000000" and mask is None:
                mask = _hex_ipv4(netmask)
        except ValueError:
            continue
    return gateway, mask


def own_ip_address():
    """This computer's address on the local network, or None if offline.

    Uses the UDP 'connect' trick: it asks the OS which interface would be
    used, without sending any traffic.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))  # TEST-NET-1, never actually contacted
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def dns_resolution_works(server, timeout=1.0):
    """Ask ``server`` to resolve example.com; True/False, None if untestable.

    Sends one small, ordinary DNS query to your own configured resolver -
    the same question your browser asks all day.
    """
    if not server:
        return None
    query = _build_dns_query("example.com")
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (server, 53))
        data, _ = sock.recvfrom(2048)
    except OSError:
        return False
    finally:
        sock.close()
    if len(data) < 12:
        return False
    rcode = data[3] & 0x0F
    answers = struct.unpack(">H", data[6:8])[0]
    return rcode == 0 and answers > 0


def _build_dns_query(name):
    """Build a minimal DNS A-record query packet for ``name``."""
    header = struct.pack(">HHHHHH", 0xD05E, 0x0100, 1, 0, 0, 0)
    question = b""
    for label in name.split("."):
        question += bytes([len(label)]) + label.encode("ascii")
    question += b"\x00" + struct.pack(">HH", 1, 1)  # type A, class IN
    return header + question


def parse_dns_answers(data):
    """Extract A-record answers from a DNS response packet.

    Returns a list of dotted addresses, or None when the packet is too
    malformed to trust. Handles name compression pointers; anything
    unexpected stops parsing instead of guessing.
    """
    if not data or len(data) < 12:
        return None
    try:
        qdcount, ancount = struct.unpack(">HH", data[4:8])
    except struct.error:
        return None
    offset = 12

    def skip_name(offset):
        jumped = False
        end = None
        hops = 0
        while offset < len(data):
            length = data[offset]
            if length == 0:
                offset += 1
                break
            if length & 0xC0 == 0xC0:
                if offset + 1 >= len(data):
                    return None
                if not jumped:
                    end = offset + 2
                offset = ((length & 0x3F) << 8) | data[offset + 1]
                jumped = True
                hops += 1
                if hops > 10:
                    return None
                continue
            offset += 1 + length
        else:
            return None
        return end if jumped else offset

    for _ in range(qdcount):
        offset = skip_name(offset)
        if offset is None or offset + 4 > len(data):
            return None
        offset += 4
    answers = []
    for _ in range(ancount):
        offset = skip_name(offset)
        if offset is None or offset + 10 > len(data):
            return None
        rtype, _rclass, _ttl, rdlen = struct.unpack(
            ">HHIH", data[offset:offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            return None
        if rtype == 1 and rdlen == 4:  # A record
            answers.append(str(ipaddress.IPv4Address(
                data[offset:offset + 4])))
        offset += rdlen
    return answers


def dns_query_answers(server, name="example.com", timeout=1.0):
    """Ask ``server`` for ``name``'s A records; list, or None if untestable."""
    if not server:
        return None
    try:
        ipaddress.ip_address(server)
    except ValueError:
        return None
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(_build_dns_query(name), (server, 53))
        data, _ = sock.recvfrom(2048)
    except OSError:
        return None
    finally:
        sock.close()
    if len(data) < 12 or (data[3] & 0x0F) != 0:
        return None
    return parse_dns_answers(data)


def compare_dns_answers(system_answers, public_answers):
    """Compare two resolvers' answers without over-claiming.

    "agree" when the answer sets overlap (CDNs legitimately return
    different subsets), "differ" when both answered with no overlap,
    "unavailable" when either side could not be tested.
    """
    if not system_answers or not public_answers:
        return "unavailable"
    if set(system_answers) & set(public_answers):
        return "agree"
    return "differ"


def collect_network(proc_dir="/proc/net", resolv_conf="/etc/resolv.conf",
                    dns_query=None):
    """Gather facts about your own connection. Never raises for expected
    conditions (no network, missing files) - missing facts stay None and
    the findings explain them in plain English."""
    net = NetworkInfo()
    net.own_ip = own_ip_address()

    gateway, mask = None, None
    try:
        with open(os.path.join(proc_dir, "route"), encoding="ascii",
                  errors="replace") as fh:
            gateway, mask = parse_route(fh.read())
    except OSError:
        pass

    if net.own_ip:
        if mask:
            net.subnet = str(ipaddress.ip_network(
                "{}/{}".format(net.own_ip, mask), strict=False))
        else:
            # No routing table to read: /24 is the common home/dorm size,
            # but say it is a guess rather than pretending certainty.
            net.subnet = str(ipaddress.ip_network(net.own_ip + "/24", strict=False))
            net.subnet_is_guess = True
        if gateway:
            net.gateway, net.gateway_source = gateway, "routing table"
        else:
            net.gateway = str(ipaddress.ip_network(
                net.own_ip + "/24", strict=False).network_address + 1)
            net.gateway_source = "guess"

    if net.gateway:
        net.gateway_open_ports = probe_ports(net.gateway, GATEWAY_PORTS)

    try:
        with open(resolv_conf, encoding="ascii", errors="replace") as fh:
            net.dns_servers = parse_resolv_conf(fh.read())
    except OSError:
        net.dns_servers = []

    if net.dns_servers:
        query = dns_query or dns_query_answers
        system_answers = query(net.dns_servers[0])
        net.dns_answers = system_answers or []
        net.dns_works = bool(system_answers)
        # Second signal: ask a well-known public resolver the same
        # question. If the configured resolver already is that public
        # one, ask the other well-known one instead.
        public = "8.8.8.8" if net.dns_servers[0] == "1.1.1.1" else "1.1.1.1"
        net.dns_public_server = public
        public_answers = query(public)
        net.dns_public_answers = public_answers or []
        net.dns_comparison = compare_dns_answers(system_answers,
                                                 public_answers)
    return net


# --------------------------------------------------------------------------
# Turning facts into findings.
# --------------------------------------------------------------------------

def _listener_finding_base(lst):
    """One finding for one listening service, TCP or UDP."""
    info = (UDP_SERVICES if lst.protocol == "udp" else SERVICES).get(lst.port)
    port_label = "{}port {}".format(
        "UDP " if lst.protocol == "udp" else "", lst.port)
    if lst.scope == "loopback":
        if info:
            return Finding(
                "ok",
                "{} ({}) is only reachable from this computer".format(
                    info.name, port_label),
                "{} It is bound to {}, so {}. This is the safe way to run it.".format(
                    info.what, lst.address, SCOPE_PLAIN[lst.scope]),
                "No action needed. Keep it bound to loopback unless you "
                "deliberately need it from other devices.",
            )
        return Finding(
            "info",
            "Something is listening on {}, loopback only".format(port_label),
            "DormShield does not recognise this service, but it is bound to {}, "
            "so {}. Loopback-only services are normally fine - many apps use "
            "them internally.".format(lst.address, SCOPE_PLAIN[lst.scope]),
            "No action needed unless you do not recognise the program.",
        )
    # Reachable from the network: the dorm can knock on this door.
    if info:
        return Finding(
            info.severity_exposed,
            "{} ({}) is reachable from your whole network".format(
                info.name, port_label),
            "{} It is bound to {}, so {}. {}".format(
                info.what, lst.address, SCOPE_PLAIN[lst.scope], info.why),
            info.fix,
        )
    return Finding(
        "check",
        "Unknown service on {} is reachable from your whole network".format(
            port_label),
        "Something on this computer is listening on {}, bound to {}, so {}. "
        "DormShield does not know what it is - and a service you cannot name is "
        "a service you cannot vouch for. It may be a game, a VPN, or a class "
        "project you meant to share.".format(
            port_label, lst.address, SCOPE_PLAIN[lst.scope]),
        "Find out what it is. If you do not recognise it, close the program "
        "or bind it to 127.0.0.1.",
    )



def _owner_sentence(lst):
    """Which program holds this door - or an honest "could not tell"."""
    if lst.process:
        pid_note = " (process {})".format(lst.pid) if lst.pid else ""
        return " The program holding this door is '{}'{}.".format(
            lst.process, pid_note)
    if lst.pid:
        return (" The program holding this door is process {} "
                "(this system does not show its name here).").format(lst.pid)
    return (" DormShield could not identify which program holds this door "
            "- it may belong to the system or another user.")


def _listener_finding(lst):
    """Listener finding plus the which-program answer."""
    finding = _listener_finding_base(lst)
    return replace(
        finding,
        explanation=finding.explanation + _owner_sentence(lst),
        key="listener:{}:{}".format(lst.protocol, lst.port))


def _profile_sentence(profiles):
    if not profiles:
        return ""
    parts = ["{} {}".format(name, profiles[name])
             for name in ("Domain", "Private", "Public")
             if name in profiles]
    parts.extend("{} {}".format(name, state)
                 for name, state in profiles.items()
                 if name not in ("Domain", "Private", "Public"))
    return " Profiles: {}.".format(", ".join(parts))


def _firewall_finding(info):
    """Turn firewall evidence into one finding, without over-claiming."""
    if info is None:
        return None
    evidence = info.detail or "No firewall detail was available."
    evidence += _profile_sentence(info.profiles)
    if info.state == "on":
        return Finding(
            "ok",
            "Your computer firewall is on",
            evidence + " A firewall is a second line of defence: it can "
            "refuse dorm-network connections even when a service binds "
            "to all interfaces.",
            "Keep it on. Review allowed apps occasionally, and still "
            "fix exposed services - a firewall is not a substitute for "
            "locking doors.",
            key="firewall:state",
        )
    if info.state == "partial":
        return Finding(
            "check",
            "Your computer firewall is only partly on",
            evidence + " Because DormShield cannot tell which profile "
            "this network uses, it cannot promise this connection is "
            "protected.",
            "Turn the firewall on for every profile, especially Public, "
            "before trusting it on dorm Wi-Fi.",
            key="firewall:state",
        )
    if info.state == "off" and info.confidence == "direct":
        return Finding(
            "fix",
            "Your computer firewall is off",
            evidence + " Without it, every service bound to all "
            "interfaces is directly reachable from the dorm network, "
            "with no second line of defence.",
            "Turn the operating-system firewall on, set dorm Wi-Fi to "
            "Public where that option exists, and review which apps "
            "are allowed through.",
            key="firewall:state",
        )
    if info.state == "off":
        return Finding(
            "check",
            "No active host firewall was detected",
            evidence + " If no other packet filter is running, services "
            "bound to all interfaces have no second line of defence.",
            "Check your operating system's firewall settings and turn "
            "a host firewall on if none is active.",
            key="firewall:state",
        )
    return Finding(
        "info",
        "DormShield could not determine your firewall state",
        evidence + " Unknown does not mean off; it means this scan "
        "could not verify the setting from the evidence available.",
        "Check the firewall setting in your operating system's "
        "security settings, especially before using shared Wi-Fi.",
        key="firewall:state",
    )


def _network_findings(net):
    """Findings about your address, gateway, and DNS settings."""
    findings = []

    if net.own_ip is None:
        findings.append(Finding(
            "info",
            "No local network connection detected",
            "DormShield could not find this computer's address on a local "
            "network. You may be offline, or on a connection type it cannot "
            "see. The service checks above still apply.",
            "Connect to your dorm or home network and run the scan again "
            "for the full picture.",
        ))
    else:
        subnet_note = " (subnet size is a guess - no routing table to read)" \
            if net.subnet_is_guess else ""
        gateway_note = ""
        if net.gateway_source == "guess":
            gateway_note = " The gateway address is a guess (the usual .1 address)."
        findings.append(Finding(
            "info",
            "Your address on this network is {}".format(net.own_ip),
            "Your computer is {} on subnet {}{}. Your router (gateway) is at "
            "{}.{}".format(net.own_ip, net.subnet, subnet_note,
                           net.gateway, gateway_note),
            "",
        ))

    # Gateway admin exposure - your own router only.
    if net.gateway and net.gateway_open_ports is not None:
        open_ports = net.gateway_open_ports
        if 23 in open_ports:
            findings.append(Finding(
                "fix",
                "Your router accepts Telnet logins (port 23)",
                "Telnet sends the router admin password as plain text. Anyone "
                "on the dorm network who captures it owns your router - and "
                "can redirect everyone's traffic.",
                "Log in to the router admin page and disable Telnet. Use the "
                "HTTPS admin page or SSH instead.",
            ))
        if 80 in open_ports or 8080 in open_ports:
            findings.append(Finding(
                "check",
                "Your router admin page is reachable over plain HTTP",
                "The admin page at {} answers on an unencrypted port. The "
                "password you type there crosses the dorm network readable "
                "by anyone listening.".format(net.gateway),
                "Prefer the router's HTTPS admin page if it has one, use a "
                "long unique admin password, and never use the factory "
                "default (like admin/admin).",
            ))
        if open_ports == [443]:
            findings.append(Finding(
                "ok",
                "Your router admin page uses HTTPS only",
                "The gateway at {} answered only on port 443, the encrypted "
                "admin page. That is the right way to manage a router.".format(
                    net.gateway),
                "Keep the admin password long and unique, and install "
                "firmware updates when offered.",
            ))
        if not open_ports:
            findings.append(Finding(
                "info",
                "No router admin page answered at {}".format(net.gateway),
                "None of the usual admin ports (80, 443, 8080, 23) answered "
                "on your gateway. That can be good - admin access may be "
                "restricted - or the gateway address may be different on "
                "this network.",
                "If this is your own router, check its admin settings from "
                "its manual or app. On dorm-managed Wi-Fi, there is nothing "
                "for you to change here.",
            ))

    # DNS settings.
    if not net.dns_servers:
        findings.append(Finding(
            "check",
            "No DNS servers found in your settings",
            "DormShield could not find any DNS resolver configured on this "
            "computer. Without DNS, names like example.com cannot be turned "
            "into addresses, so browsing would fail.",
            "Check your network connection. On most systems, reconnecting "
            "to Wi-Fi restores DNS settings automatically.",
        ))
    else:
        for server in net.dns_servers:
            findings.append(_dns_server_finding(server))
        if net.dns_comparison == "differ":
            findings.append(Finding(
                "check",
                "DNS answers differ between resolvers",
                "DormShield asked your resolver ({}) and a well-known "
                "public resolver ({}) for the same test name, and they "
                "returned completely different addresses. That can be "
                "innocent - big sites use CDNs that answer differently "
                "by location, and some networks filter DNS on purpose - "
                "but it is also what DNS hijacking or a misdirected "
                "resolver looks like, so it is worth a look.".format(
                    net.dns_servers[0], net.dns_public_server),
                "If you did not choose this resolver yourself, set DNS "
                "to your router's default or a well-known resolver such "
                "as 1.1.1.1 or 8.8.8.8, then scan again.",
            ))
        elif net.dns_works is True:
            second = ""
            if net.dns_comparison == "agree":
                second = (" A well-known public resolver ({}) gave a "
                          "matching answer to the same test lookup, "
                          "which is a good sign nobody is rewriting "
                          "your DNS.".format(net.dns_public_server))
            elif net.dns_comparison == "unavailable":
                second = (" DormShield also tried a well-known public "
                          "resolver ({}) as a second opinion, but could "
                          "not reach it - some dorm networks block "
                          "outside DNS, so this alone is not a "
                          "problem.".format(net.dns_public_server))
            findings.append(Finding(
                "ok",
                "DNS resolution works",
                "Your resolver answered a test lookup, so name resolution "
                "is functioning." + second,
                "",
            ))
        elif net.dns_works is False:
            findings.append(Finding(
                "check",
                "DNS resolution did not answer",
                "DormShield asked your first DNS server ({}) to resolve a "
                "test name and got no useful answer. Browsing may fail or "
                "feel broken even though Wi-Fi looks connected.".format(
                    net.dns_servers[0]),
                "Try reconnecting to Wi-Fi. If it persists, set a well-known "
                "resolver such as 1.1.1.1 (Cloudflare) or 8.8.8.8 (Google) "
                "in your network settings.",
            ))
    return findings


def _dns_server_finding(server):
    """Explain one configured DNS resolver in plain English."""
    try:
        ip = ipaddress.ip_address(server)
    except ValueError:
        return Finding(
            "check",
            "Unusual DNS server entry: {}".format(server),
            "This does not look like a normal DNS server address.",
            "Check your network settings; a normal entry looks like "
            "192.168.1.1 or 1.1.1.1.",
        )
    if ip.is_loopback:
        return Finding(
            "info",
            "DNS goes through a resolver on this computer ({})".format(server),
            "A local resolver (often from a VPN or privacy tool) answers "
            "your lookups. That is a deliberate setup on most machines.",
            "No action needed if you installed it on purpose.",
        )
    if ip.is_private:
        return Finding(
            "info",
            "DNS is provided by your local network ({})".format(server),
            "Your router or dorm network answers DNS lookups. That is the "
            "normal default. It also means the network operator can see "
            "which site names you look up (HTTPS still protects page "
            "contents).",
            "Fine for everyday use. For more privacy on shared networks, "
            "use a VPN or a well-known public resolver.",
        )
    provider = KNOWN_RESOLVERS.get(server)
    if provider:
        return Finding(
            "info",
            "DNS is provided by {} ({})".format(provider, server),
            "Your lookups go to {}'s public resolver instead of the dorm "
            "network's. {} can see which site names you look up; the dorm "
            "network cannot.".format(provider, provider),
            "No action needed - this is a common, deliberate choice.",
        )
    return Finding(
        "check",
        "DNS is provided by an unfamiliar server ({})".format(server),
        "Your lookups go to a public server DormShield does not recognise. "
        "Whoever runs it can see which sites you look up, and a malicious "
        "resolver can send you to fake sites.",
        "If you did not set this yourself, change DNS to your router's "
        "default or a well-known resolver such as 1.1.1.1 or 8.8.8.8.",
    )


def _network_finding_key(finding):
    """Stable identity for a network finding, from its title."""
    title = finding.title
    if "firewall" in title.lower():
        return "firewall:state"
    if title.startswith("No local network"):
        return "network:no-connection"
    if title.startswith("Your address on this network"):
        return "network:address"
    if "router accepts Telnet" in title:
        return "gateway:telnet"
    if "router admin page is reachable over plain HTTP" in title:
        return "gateway:http"
    if "router admin page uses HTTPS" in title:
        return "gateway:https"
    if title.startswith("No router admin page"):
        return "gateway:none"
    if title.startswith("No DNS servers"):
        return "dns:none"
    if title.startswith("DNS answers differ"):
        return "dns:comparison"
    if title.startswith("DNS resolution"):
        return "dns:resolution"
    if "DNS" in title:
        # Per-server findings: identity is the server address in the title.
        for token in title.replace("(", " ").replace(")", " ").split():
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            return "dns:server:{}".format(token)
        return "dns:server"
    return "finding:" + "-".join(title.lower().split()[:6])


def build_findings(listeners, network, firewall=None):
    """Turn collected facts into findings. Used for real and demo scans."""
    findings = []
    if listeners:
        findings.extend(_listener_finding(lst) for lst in listeners)
    else:
        findings.append(Finding(
            "ok",
            "No services are listening on this computer",
            "Nothing on this computer is accepting network connections. "
            "That is the quietest, safest starting point - there are no "
            "doors for the dorm network to knock on.",
            "No action needed.",
            key="listeners:none",
        ))
    for finding in _network_findings(network):
        if not finding.key:
            finding = replace(finding, key=_network_finding_key(finding))
        findings.append(finding)
    firewall_finding = _firewall_finding(firewall)
    if firewall_finding is not None:
        findings.append(firewall_finding)
    return findings


def summarize(findings):
    """Honest counts by severity. No scores, no percentages."""
    counts = {"fix": 0, "check": 0, "ok": 0, "info": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def run_scan():
    """Collect real facts about this machine and build findings."""
    listeners, method = collect_listeners()
    network = collect_network()
    firewall = collect_firewall()
    return ScanResult(
        listeners=listeners,
        network=network,
        findings=build_findings(listeners, network, firewall),
        demo=False,
        method=method,
        platform=platform.system(),
        firewall=firewall,
    )
