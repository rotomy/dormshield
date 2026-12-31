"""One-command field-test capture for a real Mac or Windows machine.

Smart review R1's top decision was to validate DormShield on real
non-Linux hardware. Julian's MacBook is that machine, so this module
captures everything needed to replay reality later as test fixtures:
the exact ``lsof`` output DormShield parses, the routing/DNS facts it
currently guesses at on macOS, and a full DormShield scan (text + JSON),
all in one plain-text file he can paste back.

Smart R2 decision 10 prepared the same flow for Windows (``netstat``,
firewall profile states, DNS servers via ``netsh``/``ipconfig``, route
table), so the first Windows volunteer is one command away from a
replayable capture. Until that capture exists, the Windows path is
fixture-tested only and the README says so.

Privacy: usernames, the home-directory path, the hostname, and MAC
addresses are redacted before anything is written. IP addresses, open
ports, and program names remain, because they are the point of the
capture - so review the file before sharing it publicly.
"""

import getpass
import os
import platform
import re
import socket
import subprocess
import sys
from datetime import datetime, timezone

SECTION_START = "===== SECTION: {} ====="
SECTION_END = "===== END SECTION: {} ====="

# Colon form (macOS/Linux ifconfig), hyphen form (Windows ipconfig),
# and space-separated form (Windows route print interface list).
_MAC_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b"
    r"|\b(?:[0-9a-fA-F]{2} ){5}[0-9a-fA-F]{2}\b")


def redact(text, username=None, home=None, hostname=None):
    """Remove personal identifiers that are not needed for debugging."""
    if text is None:
        return ""
    username = username if username is not None else _safe_username()
    home = home if home is not None else os.path.expanduser("~")
    hostname = hostname if hostname is not None else _safe_hostname()
    if home and home != "~":
        text = text.replace(home, "<home>")
    if hostname:
        text = text.replace(hostname, "<hostname>")
        short = hostname.split(".", 1)[0]
        if short and short != hostname:
            text = text.replace(short, "<hostname>")
    if username:
        # Whole-token replacement only: lsof's USER column and paths,
        # without mangling unrelated words that contain the name.
        text = re.sub(r"(?<![A-Za-z0-9_.-])" + re.escape(username) +
                      r"(?![A-Za-z0-9_.-])", "<user>", text)
    text = _MAC_RE.sub("<mac-address>", text)
    return text


def _safe_username():
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER") or os.environ.get("USERNAME") or ""


def _safe_hostname():
    try:
        return socket.gethostname()
    except OSError:
        return ""


def commands_for_system(system):
    """Read-only OS queries whose output DormShield depends on."""
    if system == "Darwin":
        return [
            ("sw-vers", ["sw_vers"]),
            ("uname", ["uname", "-a"]),
            ("lsof-tcp", ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]),
            ("lsof-udp", ["lsof", "-nP", "-iUDP"]),
            ("route-default", ["route", "-n", "get", "default"]),
            ("scutil-dns", ["scutil", "--dns"]),
            ("macos-firewall", [
                "/usr/libexec/ApplicationFirewall/socketfilterfw",
                "--getglobalstate"]),
            ("ifconfig", ["ifconfig"]),
        ]
    if system == "Windows":
        # Everything DormShield parses or guesses at on Windows:
        # netstat listeners, firewall profile states, and the DNS /
        # gateway facts ipconfig and netsh report. nslookup shows
        # which resolver actually answers. All read-only.
        return [
            ("ver", ["cmd", "/c", "ver"]),
            ("netstat", ["netstat", "-ano"]),
            ("windows-firewall", [
                "netsh", "advfirewall", "show", "allprofiles", "state"]),
            ("ipconfig", ["ipconfig", "/all"]),
            ("dns-servers", [
                "netsh", "interface", "ip", "show", "dnsservers"]),
            ("nslookup", ["nslookup", "example.com"]),
            ("route-print", ["route", "print"]),
        ]
    return [
        ("uname", ["uname", "-a"]),
        ("ip-route", ["ip", "route"]),
        ("ip-addr", ["ip", "addr"]),
        ("ufw-status", ["ufw", "status"]),
        ("firewalld-state", ["firewall-cmd", "--state"]),
        ("ufw-config", ["cat", "/etc/ufw/ufw.conf"]),
        ("resolv-conf", ["cat", "/etc/resolv.conf"]),
    ]


def _default_runner(command):
    return subprocess.run(command, capture_output=True, text=True,
                          errors="replace", timeout=20)


def capture_command(label, command, runner=None):
    """Run one read-only command; return a section dict, never raise."""
    runner = runner or _default_runner
    section = {"label": label, "command": list(command),
               "returncode": None, "stdout": "", "stderr": ""}
    try:
        proc = runner(command)
    except FileNotFoundError:
        section["stderr"] = "(command not found on this machine)"
        return section
    except subprocess.TimeoutExpired:
        section["stderr"] = "(command timed out after 20 seconds)"
        return section
    except OSError as exc:
        section["stderr"] = "(could not run: {})".format(exc)
        return section
    section["returncode"] = getattr(proc, "returncode", None)
    section["stdout"] = getattr(proc, "stdout", "") or ""
    section["stderr"] = getattr(proc, "stderr", "") or ""
    return section


def _render_section(section):
    lines = [SECTION_START.format(section["label"])]
    if section.get("command"):
        lines.append("$ " + " ".join(section["command"]))
    if section.get("returncode") is not None:
        lines.append("exit code: {}".format(section["returncode"]))
    lines.append("--- stdout ---")
    lines.append(redact(section.get("stdout", "")).rstrip("\n"))
    if section.get("stderr"):
        lines.append("--- stderr ---")
        lines.append(redact(section["stderr"]).rstrip("\n"))
    lines.append(SECTION_END.format(section["label"]))
    return "\n".join(lines)


def _scan_sections(scan_runner=None):
    """A full DormShield scan, text and JSON, as capture sections."""
    if scan_runner is not None:
        text, json_text = scan_runner()
    else:
        from .checks import run_scan
        from .report import render_json, render_terminal
        result = run_scan()
        text = render_terminal(result)
        json_text = render_json(result)
    return [
        {"label": "dormshield-scan", "command": ["python3", "-m",
         "dormshield", "scan"], "returncode": 0, "stdout": text,
         "stderr": ""},
        {"label": "dormshield-json", "command": ["python3", "-m",
         "dormshield", "scan", "--json"], "returncode": 0,
         "stdout": json_text, "stderr": ""},
    ]


def collect_field_test(system=None, runner=None, scan_runner=None,
                       now=None):
    """Build the whole field-test capture as one text document."""
    system = system or platform.system()
    now = now or datetime.now(timezone.utc)
    header = [
        "DormShield field test capture",
        "Generated: {}".format(now.strftime("%Y-%m-%dT%H:%M:%SZ")),
        "System: {} {}".format(system, platform.release()),
        "Python: {}".format(platform.python_version()),
        "",
        "Usernames, home path, hostname, and MAC addresses are redacted.",
        "IP addresses, open ports, and program names remain - review this",
        "file before sharing it publicly.",
        "",
    ]
    sections = [capture_command(label, command, runner=runner)
                for label, command in commands_for_system(system)]
    sections.extend(_scan_sections(scan_runner=scan_runner))
    body = "\n\n".join(_render_section(section) for section in sections)
    return "\n".join(header) + body + "\n"


def parse_field_test_sections(text):
    """Extract {label: stdout} from a capture, for fixture replay tests.

    This is how a real Mac capture becomes a regression fixture: drop the
    (reviewed, redacted) file into tests/fixtures/ and the replay test
    feeds its lsof/netstat sections through the real parsers.
    """
    sections = {}
    current = None
    in_stdout = False
    buffer = []
    for line in text.splitlines():
        start = re.match(r"===== SECTION: (.+) =====", line)
        end = re.match(r"===== END SECTION: (.+) =====", line)
        if start:
            current = start.group(1)
            in_stdout = False
            buffer = []
            continue
        if end and current is not None:
            sections[current] = "\n".join(buffer).strip("\n")
            current = None
            in_stdout = False
            continue
        if current is None:
            continue
        if line == "--- stdout ---":
            in_stdout = True
            continue
        if line == "--- stderr ---":
            in_stdout = False
            continue
        if in_stdout:
            buffer.append(line)
    return sections


def write_field_test(path, **kwargs):
    text = collect_field_test(**kwargs)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    output = "dormshield-field-test.txt"
    if argv in (["--help"], ["-h"]):
        print("Usage: python3 scripts/field_test.py [--output PATH]")
        print("Captures real OS output plus a full DormShield scan into "
              "one redacted text file to paste back.")
        return 0
    if argv[:1] == ["--output"] and len(argv) == 2:
        output = argv[1]
    elif argv:
        print("Usage: python3 scripts/field_test.py [--output PATH]",
              file=sys.stderr)
        return 2
    write_field_test(output)
    print("Field-test capture written to {}".format(output))
    print("Review it, then paste the whole file back. Usernames, home "
          "path, hostname, and MAC addresses are already redacted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
