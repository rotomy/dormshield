"""Guided fix walkthroughs: exact steps, printed - never executed.

Smart R2 decision 6. A finding's one-line "Do:" step tells a student
*what* to change; this module tells them *how*, per operating system,
in order. The boundary is deliberate and load-bearing: DormShield is
read-only. It prints the walkthrough, the student reads it, decides,
and runs or clicks each step themselves. Nothing here changes a
setting, stops a service, or edits a config file.

Guides cover the findings students actually hit: Docker/Jupyter/Ollama
exposure, Telnet, SMB file sharing, a firewall that is off, and DNS
surprises. Lookup works like ``explain``: topic name, alias, or the
port number from the finding.
"""

import textwrap
from dataclasses import dataclass

OS_NAMES = ("macos", "windows", "linux")
OS_TITLES = {"macos": "macOS", "windows": "Windows", "linux": "Linux"}


@dataclass(frozen=True)
class FixGuide:
    """One read-only walkthrough: why, then exact steps per OS."""

    key: str
    title: str
    why: str  # one plain paragraph: what fixing this achieves
    steps: dict  # OS name -> tuple of step strings, in order
    verify: str  # how to prove the fix landed


_VERIFY = (
    "Re-run DormShield to prove it landed: save a scan before you start "
    "(scan --save before.json), then afterwards run verify before.json "
    "or scan --diff before.json. The finding should read FIXED or be "
    "gone from the flagged list."
)

FIX_GUIDES = {
    "docker": FixGuide(
        key="docker",
        title="Fix guide: Docker API exposed on the network (port 2375)",
        why="The plain Docker API has no login. Anyone on the dorm network "
        "who can reach port 2375 can start a container with access to "
        "your files - effectively full control of the computer. The fix "
        "is to stop offering the API on the network and go back to "
        "Docker's local socket (or an SSH context), which only programs "
        "on this computer can use.",
        steps={
            "macos": (
                "Open Docker Desktop, then Settings > General.",
                "Untick 'Expose daemon on tcp://localhost:2375 without TLS' "
                "if it is ticked, and click Apply & restart.",
                "If you started Docker from a terminal or a config file "
                "with a '-H tcp://0.0.0.0:2375' option, remove that option "
                "- it is what offers the API to the whole network.",
                "Check your contexts with 'docker context ls'. The "
                "'default' context (local socket) is the safe one; remove "
                "any context pointing at tcp://...:2375 you do not need.",
            ),
            "windows": (
                "Open Docker Desktop, then Settings > General.",
                "Untick 'Expose daemon on tcp://localhost:2375 without TLS' "
                "if it is ticked, and click Apply & restart.",
                "If a shortcut, script, or DOCKER_HOST environment variable "
                "points at tcp://0.0.0.0:2375 or tcp://<your-address>:2375, "
                "remove it (Settings > System > About > Advanced system "
                "settings > Environment Variables).",
                "In PowerShell, run 'docker context ls' and remove any "
                "context pointing at port 2375 that you do not need.",
            ),
            "linux": (
                "Find where the TCP listener is configured: check "
                "/etc/docker/daemon.json for a 'hosts' entry containing "
                "tcp://0.0.0.0:2375, and any systemd override "
                "(/etc/systemd/system/docker.service.d/) with '-H tcp://'.",
                "Remove the tcp:// entry. Keep the local socket "
                "(unix:///var/run/docker.sock) so Docker keeps working "
                "for programs on this computer.",
                "Restart Docker yourself: 'sudo systemctl restart docker'. "
                "Running containers will restart with it, so pick a "
                "moment when that is OK.",
                "If another device truly needs remote Docker, use an SSH "
                "context instead ('docker context create --docker "
                "host=ssh://user@host'), never plain port 2375.",
            ),
        },
        verify=_VERIFY,
    ),
    "jupyter": FixGuide(
        key="jupyter",
        title="Fix guide: Jupyter notebook reachable from the network "
        "(port 8888)",
        why="A Jupyter notebook runs code. If the server listens on all "
        "interfaces, anyone on the dorm network who gets past (or around) "
        "the token can run commands as you. The fix is to bind Jupyter "
        "to 127.0.0.1 so only this computer can reach it, keep token "
        "authentication on, and stop the server when you finish.",
        steps={
            "macos": (
                "In the Terminal window running Jupyter, press Ctrl-C and "
                "confirm with 'y' to stop the server.",
                "Restart it bound to loopback: 'jupyter lab "
                "--ip=127.0.0.1' (or 'jupyter notebook --ip=127.0.0.1'). "
                "Never use --ip=0.0.0.0 on a shared network.",
                "Keep the token: do not pass --ServerApp.token='' or "
                "--NotebookApp.token=''. Treat the login link like a "
                "password and do not paste it into shared chats.",
                "To make loopback the default, add "
                "\"c.ServerApp.ip = '127.0.0.1'\" to "
                "~/.jupyter/jupyter_server_config.py.",
            ),
            "windows": (
                "In the PowerShell or Anaconda Prompt window running "
                "Jupyter, press Ctrl+C and confirm with 'y' to stop it.",
                "Restart it bound to loopback: 'jupyter lab "
                "--ip=127.0.0.1' (or 'jupyter notebook --ip=127.0.0.1'). "
                "Never use --ip=0.0.0.0 on a shared network.",
                "Keep the token: do not pass --ServerApp.token='' or "
                "--NotebookApp.token=''. Treat the login link like a "
                "password.",
                "To make loopback the default, add "
                "\"c.ServerApp.ip = '127.0.0.1'\" to "
                "%USERPROFILE%\\.jupyter\\jupyter_server_config.py.",
            ),
            "linux": (
                "In the terminal running Jupyter, press Ctrl-C and "
                "confirm with 'y' to stop the server.",
                "Restart it bound to loopback: 'jupyter lab "
                "--ip=127.0.0.1' (or 'jupyter notebook --ip=127.0.0.1'). "
                "Never use --ip=0.0.0.0 on a shared network.",
                "Keep the token: do not pass --ServerApp.token='' or "
                "--NotebookApp.token=''. Treat the login link like a "
                "password.",
                "To make loopback the default, add "
                "\"c.ServerApp.ip = '127.0.0.1'\" to "
                "~/.jupyter/jupyter_server_config.py. If Jupyter runs as "
                "a systemd service, edit its unit's command line the same "
                "way and restart the service.",
            ),
        },
        verify=_VERIFY,
    ),
    "ollama": FixGuide(
        key="ollama",
        title="Fix guide: Ollama local AI API exposed (port 11434)",
        why="Ollama's API is built for your own programs and has no user "
        "login. Bound to all interfaces, the whole dorm can spend your "
        "processor and memory running models, and may be able to manage "
        "downloaded models. Ollama binds to 127.0.0.1 by default; "
        "exposure almost always means the OLLAMA_HOST environment "
        "variable was set to 0.0.0.0. The fix is to unset it (or set it "
        "back to 127.0.0.1) and restart Ollama.",
        steps={
            "macos": (
                "Quit Ollama from its menu-bar icon.",
                "If you set the variable for the app, clear it: "
                "'launchctl unsetenv OLLAMA_HOST' in Terminal. Also "
                "remove any 'export OLLAMA_HOST=0.0.0.0' line from "
                "~/.zshrc or ~/.bash_profile.",
                "Start Ollama again. With no OLLAMA_HOST set it listens "
                "on 127.0.0.1 only, which is what you want.",
                "If another device truly needs your models, share "
                "briefly behind an encrypted, password-protected proxy - "
                "not by binding Ollama to the dorm network.",
            ),
            "windows": (
                "Quit Ollama from the system tray icon.",
                "Open Settings > System > About > Advanced system "
                "settings > Environment Variables and delete the "
                "OLLAMA_HOST variable if it is set to 0.0.0.0 (check both "
                "the user and system lists).",
                "Start Ollama again. With no OLLAMA_HOST set it listens "
                "on 127.0.0.1 only.",
                "If another device truly needs your models, share "
                "briefly behind an encrypted, password-protected proxy - "
                "not by binding Ollama to the dorm network.",
            ),
            "linux": (
                "Check where OLLAMA_HOST is set: 'systemctl cat ollama' "
                "shows the service definition; also check your shell "
                "profile for an export line.",
                "Remove the 'Environment=\"OLLAMA_HOST=0.0.0.0\"' line "
                "('sudo systemctl edit ollama' opens an override editor), "
                "or change it to 127.0.0.1.",
                "Apply it yourself: 'sudo systemctl daemon-reload' then "
                "'sudo systemctl restart ollama'. If you run 'ollama "
                "serve' by hand, stop it and restart without the "
                "variable: 'OLLAMA_HOST=127.0.0.1 ollama serve'.",
                "If another device truly needs your models, share "
                "briefly behind an encrypted, password-protected proxy - "
                "not by binding Ollama to the dorm network.",
            ),
        },
        verify=_VERIFY,
    ),
    "telnet": FixGuide(
        key="telnet",
        title="Fix guide: Telnet reachable (port 23)",
        why="Telnet sends usernames, passwords, and commands as plain "
        "readable text. There is no safe way to run it on a shared "
        "network. The fix is to turn it off everywhere it appears - "
        "this computer and your router - and use SSH instead, which "
        "does the same job encrypted.",
        steps={
            "macos": (
                "macOS does not ship a Telnet server, so a Telnet finding "
                "usually means your router, or a tool you installed. "
                "Note the program name in the scan finding.",
                "If it is a program you installed (for example via "
                "Homebrew), stop it and remove it from Login Items "
                "(System Settings > General > Login Items) so it does "
                "not come back at boot.",
                "If the finding is about your router (gateway port 23), "
                "open the router admin page, find Telnet under "
                "Administration / Remote Management, turn it off, and "
                "change the admin password while you are there.",
                "Use SSH for remote login instead: System Settings > "
                "General > Sharing > Remote Login, only if you need it.",
            ),
            "windows": (
                "Press Win+R, type 'services.msc', and look for a "
                "'Telnet' service. Modern Windows does not install one "
                "by default; if it exists, double-click it, set Startup "
                "type to Disabled, and click Stop.",
                "The same from an administrator PowerShell, if the "
                "service exists: 'Stop-Service TlntSvr' then 'Set-Service "
                "TlntSvr -StartupType Disabled'.",
                "If the finding is about your router (gateway port 23), "
                "open the router admin page, find Telnet under "
                "Administration / Remote Management, turn it off, and "
                "change the admin password while you are there.",
                "Use SSH for remote login instead (Settings > System > "
                "Optional features > OpenSSH Server), only if you need it.",
            ),
            "linux": (
                "See what provides it: 'systemctl status telnet.socket' "
                "and 'ss -tlnp | grep :23' name the service and program.",
                "Turn it off yourself: 'sudo systemctl disable --now "
                "telnet.socket' (and 'inetd' or 'xinetd' if one of those "
                "is the provider).",
                "Optionally remove the package so it cannot return: for "
                "example 'sudo apt remove telnetd' on Debian/Ubuntu.",
                "If the finding is about your router (gateway port 23), "
                "disable Telnet in the router admin page and change the "
                "admin password. Use SSH ('sudo systemctl enable --now "
                "ssh') for remote login instead, only if you need it.",
            ),
        },
        verify=_VERIFY,
    ),
    "smb": FixGuide(
        key="smb",
        title="Fix guide: SMB file sharing exposed (ports 139/445)",
        why="SMB file sharing was built for trusted networks and has a "
        "long history of wormable holes (WannaCry spread through it). "
        "On dorm Wi-Fi, hundreds of strangers' computers can probe your "
        "shares. The fix is to turn sharing off if you do not use it; "
        "if you do, share specific folders with a password and set the "
        "network profile to Public so sharing stays locked down.",
        steps={
            "macos": (
                "Open System Settings > General > Sharing.",
                "Turn File Sharing off if you do not use it.",
                "If you keep it: share only specific folders (never your "
                "whole home folder), remove 'Everyone' access, and "
                "require your account password.",
                "Keep macOS updated - SMB holes are patched through "
                "normal system updates.",
            ),
            "windows": (
                "Set the dorm network to Public: Settings > Network & "
                "internet > Wi-Fi > your network > Network profile type "
                "> Public. Windows then blocks file sharing by default.",
                "Check sharing switches: Settings > Network & internet > "
                "Advanced network settings > Advanced sharing settings - "
                "turn off File and printer sharing for the Public "
                "profile (and Private too, unless you use it).",
                "If you keep sharing: share specific folders only, "
                "require a password (turn off password-free sharing), "
                "and never share your whole drive.",
                "Keep Windows updated - SMB holes are patched through "
                "Windows Update.",
            ),
            "linux": (
                "If you do not use Samba sharing, turn it off yourself: "
                "'sudo systemctl disable --now smbd nmbd'.",
                "If you keep it, restrict it to this computer in "
                "/etc/samba/smb.conf under [global]: 'bind interfaces "
                "only = yes' and 'interfaces = lo', then restart with "
                "'sudo systemctl restart smbd'.",
                "Share specific folders only, require a Samba password "
                "('sudo smbpasswd -a <user>'), and remove guest access "
                "('guest ok = no').",
                "Keep the system updated - SMB holes are patched through "
                "normal package updates.",
            ),
        },
        verify=_VERIFY,
    ),
    "firewall": FixGuide(
        key="firewall",
        title="Fix guide: host firewall off or partly on",
        why="The host firewall is the bouncer for your computer's doors: "
        "even if a service binds to all interfaces, the firewall can "
        "refuse the dorm network. It only helps when it is on for the "
        "network you are actually using. Turning it on is a five-minute "
        "fix; afterwards, review the allowed-apps list, because an app "
        "you allowed once stays allowed.",
        steps={
            "macos": (
                "Open System Settings > Network > Firewall and turn it "
                "on.",
                "Click Options and review which apps may accept incoming "
                "connections; remove anything you do not recognise or no "
                "longer use.",
                "The same from Terminal, if you prefer: 'sudo "
                "/usr/libexec/ApplicationFirewall/socketfilterfw "
                "--setglobalstate on'. DormShield prints this; you run "
                "it.",
            ),
            "windows": (
                "Open Settings > Privacy & security > Windows Security > "
                "Firewall & network protection.",
                "Turn the firewall on for every profile listed - Domain, "
                "Private, and especially Public, which is the profile "
                "dorm Wi-Fi should use.",
                "The same from an administrator PowerShell: "
                "'Set-NetFirewallProfile -Profile Domain,Private,Public "
                "-Enabled True'. Then review 'Allow an app through "
                "firewall' and remove entries you do not recognise.",
            ),
            "linux": (
                "Check what you have first: 'sudo ufw status' or "
                "'systemctl status firewalld'. DormShield reports "
                "evidence, not certainty - nftables may already be "
                "filtering.",
                "If you log in over SSH, allow it BEFORE enabling, or you "
                "can lock yourself out: 'sudo ufw allow OpenSSH'.",
                "Enable ufw yourself: 'sudo ufw enable'. Or, on "
                "firewalld systems: 'sudo systemctl enable --now "
                "firewalld'.",
                "Review the rules afterwards ('sudo ufw status "
                "numbered') and delete allows you do not recognise.",
            ),
        },
        verify=_VERIFY,
    ),
    "dns": FixGuide(
        key="dns",
        title="Fix guide: DNS resolver surprises",
        why="Your DNS resolver sees which sites you look up, and a "
        "malicious or hijacked one can send you to fake sites. A "
        "finding here means the resolver is unfamiliar, answers differ "
        "from a well-known public resolver, or your own computer is "
        "running a DNS service. The fix is to know who your resolver "
        "is: either your router (normal on dorm Wi-Fi) or a well-known "
        "public one you chose on purpose, such as 1.1.1.1 (Cloudflare) "
        "or 8.8.8.8 (Google). Note that differing answers can also be "
        "innocent - CDNs and dorm filtering do it too.",
        steps={
            "macos": (
                "Open System Settings > Wi-Fi, click Details next to "
                "your network, then the DNS tab. The listed servers are "
                "your resolvers; greyed-out entries come from the "
                "network (DHCP), which is normal.",
                "To choose your own, click '+' and add 1.1.1.1 (and "
                "1.0.0.1 as backup), or remove manual entries to go back "
                "to the network's resolver.",
                "If the finding says your computer runs a DNS service "
                "(port 53) and you did not set one up, find the program "
                "named in the scan and turn it off - your router already "
                "provides DNS.",
            ),
            "windows": (
                "Open Settings > Network & internet > Wi-Fi > your "
                "network, and look at 'DNS server assignment'. Automatic "
                "(DHCP) means the network chose your resolver, which is "
                "normal.",
                "To choose your own, click Edit, switch to Manual, turn "
                "on IPv4, and enter 1.1.1.1 as preferred and 1.0.0.1 as "
                "alternate. Switch back to Automatic to undo.",
                "If the finding says your computer runs a DNS service "
                "(port 53) and you did not set one up, find the program "
                "named in the scan and turn it off - your router already "
                "provides DNS.",
            ),
            "linux": (
                "See who your resolver is: 'resolvectl status' (or read "
                "/etc/resolv.conf). On most systems NetworkManager or "
                "systemd-resolved manages this file - do not hand-edit "
                "it, your change will be overwritten.",
                "To choose your own with NetworkManager: 'nmcli con show' "
                "to find your connection name, then 'nmcli con mod "
                "\"<name>\" ipv4.dns \"1.1.1.1 1.0.0.1\"' and reconnect. "
                "Clear it with 'nmcli con mod \"<name>\" ipv4.dns \"\"' "
                "to go back to the network's resolver.",
                "If the finding says your computer runs a DNS service "
                "(port 53) and you did not set one up (dnsmasq and "
                "friends), turn it off: 'sudo systemctl disable --now "
                "dnsmasq' if that is the program named. Your router "
                "already provides DNS.",
            ),
        },
        verify=_VERIFY,
    ),
}

# Explain-style aliases, so the word from the finding just works.
FIX_GUIDE_ALIASES = {
    "docker-api": "docker",
    "containers": "docker",
    "jupyter-notebook": "jupyter",
    "notebook": "jupyter",
    "local-ai": "ollama",
    "file-sharing": "smb",
    "filesharing": "smb",
    "samba": "smb",
    "firewall-off": "firewall",
    "host-firewall": "firewall",
    "dns-server": "dns",
    "resolver": "dns",
}

# Port numbers from findings map to the guide that fixes them.
FIX_GUIDE_PORTS = {
    23: "telnet",
    53: "dns",
    139: "smb",
    445: "smb",
    2375: "docker",
    8888: "jupyter",
    11434: "ollama",
}


def lookup_fix_guide(name):
    """Return the FixGuide for ``name`` (alias/port aware), or None."""
    key = name.strip().lower().replace(" ", "-")
    key = FIX_GUIDE_ALIASES.get(key, key)
    if key.isdigit():
        key = FIX_GUIDE_PORTS.get(int(key), key)
    return FIX_GUIDES.get(key)


def available_fix_guides():
    """Guide keys a student can ask for, sorted for display."""
    return sorted(FIX_GUIDES)


def render_fix_guide(guide, os_name="all"):
    """Render one guide as terminal text. Read-only: prints, never acts.

    ``os_name`` is "all" (default: every OS, so a roommate on another
    system can follow along) or one of OS_NAMES.
    """
    if os_name != "all" and os_name not in OS_NAMES:
        raise ValueError("unknown OS {!r} (choose from all, {})".format(
            os_name, ", ".join(OS_NAMES)))
    lines = [guide.title, "=" * len(guide.title), ""]
    lines.append(textwrap.fill(
        "Read-only walkthrough: DormShield changes nothing on your "
        "computer. Read each step, decide, and run or click it "
        "yourself. Steps that need an administrator password say so; "
        "menu names can differ slightly between OS versions.",
        width=78))
    lines.append("")
    lines.append(textwrap.fill("Why: " + guide.why, width=78,
                               subsequent_indent="  "))
    shown = OS_NAMES if os_name == "all" else (os_name,)
    for name in shown:
        lines.append("")
        lines.append("== {} ==".format(OS_TITLES[name]))
        for index, step in enumerate(guide.steps[name], start=1):
            lines.append(textwrap.fill(
                "{}. {}".format(index, step), width=78,
                subsequent_indent="   "))
    lines.append("")
    lines.append(textwrap.fill("Verify: " + guide.verify, width=78,
                               subsequent_indent="  "))
    return "\n".join(lines) + "\n"
