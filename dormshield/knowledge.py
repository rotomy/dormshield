"""Plain-English knowledge base for DormShield.

Two kinds of knowledge live here:

1. ``SERVICES`` - what common network services are, why they matter on a
   shared dorm network, how serious it is when the whole network can reach
   them, and one concrete fix step.
2. ``TOPICS`` - short explainer cards for the ``explain`` command.

Everything is written for a beginner. No jargon without an explanation.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class ServiceInfo:
    """What DormShield knows about one well-known service."""

    name: str
    what: str  # one plain sentence: what this service does
    why: str  # why it matters on a shared dorm network
    severity_exposed: str  # "fix", "check", or "ok" when the network can reach it
    fix: str  # one concrete step the student can take


SERVICES = {
    21: ServiceInfo(
        name="FTP (file transfer)",
        what="FTP is an old way to copy files between computers.",
        why="FTP sends your username, password, and files with no encryption. "
        "Anyone on the dorm network who is listening can read them.",
        severity_exposed="fix",
        fix="Turn FTP off. Use SFTP or a normal cloud drive instead - both encrypt your files.",
    ),
    22: ServiceInfo(
        name="SSH (remote login)",
        what="SSH lets you log in to this computer from another computer and run commands.",
        why="SSH itself is well encrypted, but every student on the network can now "
        "try to guess your password, all day, every day.",
        severity_exposed="check",
        fix="If you do not log in from other devices, turn SSH off. If you keep it, "
        "use a long password or, better, key-based login, and disable password login.",
    ),
    23: ServiceInfo(
        name="Telnet (old remote login)",
        what="Telnet is the ancestor of SSH: it lets someone log in to this computer remotely.",
        why="Telnet sends everything, including your password, as plain readable text. "
        "On a dorm network that is an open invitation.",
        severity_exposed="fix",
        fix="Turn Telnet off completely. Use SSH instead - it does the same job with encryption.",
    ),
    53: ServiceInfo(
        name="DNS (name lookup service)",
        what="DNS turns names like example.com into the numeric addresses computers use.",
        why="Running your own DNS service means other devices may ask your computer "
        "where websites live. A misconfigured one can be abused to attack other people.",
        severity_exposed="check",
        fix="If you did not set up a DNS server on purpose, turn it off. Your router "
        "already provides DNS for the network.",
    ),
    80: ServiceInfo(
        name="HTTP (web server)",
        what="A web server is running on this computer, serving pages over plain HTTP.",
        why="HTTP is not encrypted, so anything sent to or from this server can be read "
        "or changed by others on the network. A forgotten test server can also leak files.",
        severity_exposed="check",
        fix="If this is a class project or dev server, stop it when you are done, or make "
        "it listen on 127.0.0.1 only so only this computer can reach it.",
    ),
    139: ServiceInfo(
        name="SMB file sharing (old port)",
        what="SMB is how Windows-style file and printer sharing works.",
        why="SMB has a long history of serious security holes - the WannaCry worm spread "
        "through it. On a dorm network, hundreds of strangers' computers can knock on this door.",
        severity_exposed="fix",
        fix="Turn off file sharing if you do not use it. If you need it, share only specific "
        "folders, require a password, and keep your system updated.",
    ),
    445: ServiceInfo(
        name="SMB file sharing",
        what="SMB is how Windows-style file and printer sharing works.",
        why="SMB has a long history of serious security holes - the WannaCry worm spread "
        "through it. On a dorm network, hundreds of strangers' computers can knock on this door.",
        severity_exposed="fix",
        fix="Turn off file sharing if you do not use it. If you need it, share only specific "
        "folders, require a password, and keep your system updated.",
    ),
    443: ServiceInfo(
        name="HTTPS (encrypted web server)",
        what="A web server is running on this computer, serving pages over encrypted HTTPS.",
        why="HTTPS encrypts traffic, which is good. The main question is whether you meant "
        "to run a web server at all - forgotten servers do not get security updates.",
        severity_exposed="ok",
        fix="No action needed if you set this up on purpose. If you do not recognise it, "
        "find out which program it is and turn it off.",
    ),
    3306: ServiceInfo(
        name="MySQL database",
        what="MySQL is a database - it stores structured data for apps and websites.",
        why="Databases hold the good stuff: accounts, messages, grades in a class project. "
        "Exposed databases are scanned and attacked automatically, and dorm networks are no exception.",
        severity_exposed="fix",
        fix="Make MySQL listen on 127.0.0.1 only (bind-address = 127.0.0.1 in its config), "
        "so only programs on this computer can reach it.",
    ),
    3389: ServiceInfo(
        name="Remote Desktop (RDP)",
        what="Remote Desktop lets someone see and control this computer's screen from another device.",
        why="It is a full set of keys to your computer, and password-guessing attacks against "
        "RDP are constant. On a dorm network anyone can try.",
        severity_exposed="fix",
        fix="Turn Remote Desktop off if you do not use it. If you need it, use a long unique "
        "password, keep Windows updated, and prefer reaching it through a VPN.",
    ),
    5432: ServiceInfo(
        name="PostgreSQL database",
        what="PostgreSQL is a database - it stores structured data for apps and websites.",
        why="Like MySQL, an exposed database is a prime target for automated attacks, "
        "and it usually contains data you care about.",
        severity_exposed="fix",
        fix="Set listen_addresses = 'localhost' in postgresql.conf so only this computer "
        "can reach it, then restart the service.",
    ),
    5900: ServiceInfo(
        name="VNC (remote screen sharing)",
        what="VNC lets someone view and control this computer's screen remotely.",
        why="VNC passwords are often short and its encryption is weak or off. Whoever gets "
        "in sees everything you see.",
        severity_exposed="fix",
        fix="Turn VNC off when you are not using it, or tunnel it through SSH/VPN. "
        "Never leave it open to the whole dorm network.",
    ),
    6379: ServiceInfo(
        name="Redis database",
        what="Redis is a fast in-memory database, often used by web apps for caching.",
        why="Redis was designed for trusted networks and often has no password at all. "
        "An exposed Redis can be read, wiped, or used to break into the computer.",
        severity_exposed="fix",
        fix="Set 'bind 127.0.0.1' and a requirepass password in redis.conf, then restart Redis.",
    ),
    8080: ServiceInfo(
        name="HTTP on port 8080 (dev web server)",
        what="Port 8080 is the usual home of development web servers - class projects, "
        "test sites, and app backends.",
        why="Dev servers are built for convenience, not safety: they often show error pages "
        "with file paths, accept uploads, or have no login at all. Yours is visible to the dorm.",
        severity_exposed="check",
        fix="Bind your dev server to 127.0.0.1 (for example --host 127.0.0.1) while you work, "
        "and stop it when you are done.",
    ),
    27017: ServiceInfo(
        name="MongoDB database",
        what="MongoDB is a database that stores documents, popular in web projects.",
        why="Exposed MongoDB instances with no password have been wiped by ransom bots "
        "for years. A dorm network gives those bots an easy path in.",
        severity_exposed="fix",
        fix="Set bindIp: 127.0.0.1 in mongod.conf and enable authentication, then restart MongoDB.",
    ),
}

# UDP services: connectionless, often discovery protocols that announce
# your device to the whole dorm network by design. Some are normal and
# expected (mDNS, the DHCP client); others are classic trouble.
UDP_SERVICES = {
    53: ServiceInfo(
        name="DNS service (UDP)",
        what="A DNS service answers name lookups - turning example.com into an address - for other devices.",
        why="Running one means neighbours may ask your computer where websites live. "
        "A misconfigured DNS service can be abused to amplify attacks on other people.",
        severity_exposed="check",
        fix="If you did not set up a DNS server on purpose, turn it off. Your router "
        "already provides DNS for the network.",
    ),
    67: ServiceInfo(
        name="DHCP server (hands out network addresses)",
        what="DHCP is how devices get their network address when they join Wi-Fi. A DHCP "
        "server is the program handing those addresses out.",
        why="Only the router should do this job. A second DHCP server on a dorm network "
        "can hand out wrong settings and quietly redirect other students' traffic.",
        severity_exposed="fix",
        fix="Turn this off unless you run the network. If it came from a virtual-machine "
        "or hotspot feature, disable that feature's network sharing.",
    ),
    68: ServiceInfo(
        name="DHCP client (asks for your network address)",
        what="This is your computer asking the router for its network address - the "
        "normal client half of DHCP.",
        why="Every device on Wi-Fi does this. It is expected and harmless; it only "
        "listens for the router's reply.",
        severity_exposed="info",
        fix="No action needed. This is your computer being a normal network citizen.",
    ),
    69: ServiceInfo(
        name="TFTP (simple file transfer)",
        what="TFTP is a bare-bones file-copy service, often used to update routers and "
        "other network gear.",
        why="TFTP has no passwords and no encryption. Anyone on the dorm network can "
        "read or write the files it serves.",
        severity_exposed="fix",
        fix="Turn TFTP off when you are not actively using it to update a device.",
    ),
    123: ServiceInfo(
        name="NTP (clock synchronisation)",
        what="NTP keeps computer clocks accurate by asking time servers what time it is.",
        why="A listening NTP service is usually your system keeping time. It becomes a "
        "problem mainly if it answers time queries from the whole network, which can be "
        "abused to amplify attacks.",
        severity_exposed="info",
        fix="No action needed for the built-in time service. If you installed an NTP "
        "server yourself, restrict it to this computer.",
    ),
    137: ServiceInfo(
        name="NetBIOS name service (old Windows networking)",
        what="NetBIOS is the old Windows system for finding computers by name on a "
        "local network.",
        why="It announces your computer's name and workgroup to the whole dorm network "
        "and answers questions from strangers. Modern Windows does not need it.",
        severity_exposed="check",
        fix="Disable NetBIOS over TCP/IP in your network adapter settings, and set the "
        "network profile to Public.",
    ),
    161: ServiceInfo(
        name="SNMP (device management)",
        what="SNMP lets network managers monitor and configure devices like routers, "
        "printers, and servers.",
        why="SNMP often still uses the factory community strings 'public' and 'private' "
        "as passwords - everyone knows them. Exposed SNMP can leak device details or "
        "allow reconfiguration.",
        severity_exposed="fix",
        fix="Turn SNMP off unless you manage this device with it. If you keep it, "
        "change the community strings and prefer SNMPv3 with authentication.",
    ),
    1900: ServiceInfo(
        name="SSDP / UPnP discovery",
        what="SSDP is how devices announce themselves for UPnP - media servers, smart "
        "TVs, game consoles, and routers finding each other automatically.",
        why="It broadcasts what your device is to the whole dorm network. Worse, UPnP "
        "on routers can open ports into your devices without asking you.",
        severity_exposed="check",
        fix="If you do not use media sharing or device discovery, turn UPnP/SSDP off "
        "in the app or device settings. On your own router, disabling UPnP is a "
        "good default.",
    ),
    5353: ServiceInfo(
        name="mDNS / Bonjour (device discovery)",
        what="mDNS lets devices find each other by name without a server - AirPlay, "
        "printers, and file sharing on Apple devices all use it.",
        why="It announces your device name and the services you offer to everyone on "
        "the dorm network. That is normal for Apple devices, but worth knowing: your "
        "laptop is introducing itself to the floor.",
        severity_exposed="info",
        fix="No action needed on a Mac - this is built in. If you do not use AirPlay "
        "or sharing features, turning those off reduces what is announced.",
    ),
    5355: ServiceInfo(
        name="LLMNR (Windows name lookup fallback)",
        what="LLMNR is a Windows fallback for finding computers by name when DNS "
        "does not know the answer - it asks the whole local network instead.",
        why="Anyone on the dorm network can answer those questions and pretend to be "
        "the computer you asked for. It is a classic way to steal Windows logins on "
        "shared networks.",
        severity_exposed="check",
        fix="Disable LLMNR in Windows settings (or set the network profile to Public, "
        "which limits it), and rely on normal DNS.",
    ),
}


@dataclass(frozen=True)
class Topic:
    """One explainer card for the ``explain`` command."""

    title: str
    what: str
    why_it_matters: str
    what_to_do: str


TOPICS = {
    "telnet": Topic(
        title="Telnet - the postcard login",
        what="Telnet is a 1969 protocol for logging in to another computer and typing "
        "commands. It still shows up on old routers, printers, and forgotten services.",
        why_it_matters="Telnet sends everything as plain text - your username, your "
        "password, every command. On a shared dorm network, anyone running a packet "
        "capture can read it like a postcard. There is no safe way to use it there.",
        what_to_do="Turn Telnet off wherever you find it (your computer or your router). "
        "Use SSH instead: same job, fully encrypted. If a device only offers Telnet, "
        "keep it off the dorm network.",
    ),
    "smb": Topic(
        title="SMB - Windows-style file sharing",
        what="SMB is the protocol behind shared folders and printers. When you share a "
        "folder 'on the network', SMB is what answers the door (ports 139 and 445).",
        why_it_matters="SMB was built for trusted office networks, and it has had "
        "wormable holes - WannaCry spread through SMB in 2017. On a dorm network, "
        "hundreds of other students' computers can probe your shares, and one infected "
        "laptop can try yours next.",
        what_to_do="Turn file sharing off if you do not use it. If you need it, share "
        "specific folders only (never your whole drive), require a password, and keep "
        "your operating system updated.",
    ),
    "rdp": Topic(
        title="Remote Desktop (RDP) - your screen, from anywhere",
        what="Remote Desktop (port 3389) lets you log in and control your computer's "
        "screen from another device, as if you were sitting in front of it.",
        why_it_matters="Whoever logs in owns the machine: files, browser sessions, "
        "everything. RDP password-guessing is automated and constant, and a dorm "
        "network puts your login screen in front of every device on the floor.",
        what_to_do="Leave Remote Desktop off unless you actively use it. If you need "
        "it, use a long unique password, enable account lockout, keep Windows updated, "
        "and reach it through a VPN rather than directly.",
    ),
    "ssh": Topic(
        title="SSH - the encrypted remote login",
        what="SSH (port 22) lets you log in to a computer from another device and run "
        "commands. Unlike Telnet, everything is encrypted.",
        why_it_matters="SSH itself is solid - the risk is the password. Exposed to a "
        "dorm network, your login can be guessed at around the clock. Weak or reused "
        "passwords fall eventually.",
        what_to_do="If you do not log in from other devices, turn SSH off. If you keep "
        "it, prefer key-based login and disable password login. A long unique password "
        "is the minimum.",
    ),
    "dns": Topic(
        title="DNS - the internet's phone book",
        what="DNS translates names you type (example.com) into numeric addresses. Your "
        "computer asks a DNS resolver - usually your router, or a public one like "
        "Cloudflare's 1.1.1.1 or Google's 8.8.8.8 - for every site you visit.",
        why_it_matters="Whoever runs your resolver can see which sites you look up "
        "(not the page contents - HTTPS protects those). A malicious or hijacked "
        "resolver can also send you to fake sites. On dorm Wi-Fi, your resolver is "
        "usually chosen by the network, not by you.",
        what_to_do="Know which resolver you use - DormShield's scan tells you. A "
        "well-known public resolver (1.1.1.1, 8.8.8.8, 9.9.9.9) is a reasonable "
        "choice. For real privacy on shared networks, a VPN moves DNS lookups inside "
        "its encrypted tunnel.",
    ),
    "router": Topic(
        title="Your router - the front door of your network",
        what="The router (gateway) connects your devices to the internet and hands out "
        "local addresses. It has an admin page, usually at an address like 192.168.1.1, "
        "where its settings live.",
        why_it_matters="Whoever controls the router controls the network: they can "
        "change DNS to fake sites, open ports into your devices, or watch unencrypted "
        "traffic. Default admin passwords (admin/admin) are public knowledge, and an "
        "admin page over plain HTTP leaks the password to the dorm network.",
        what_to_do="Change the router admin password to something long and unique, "
        "turn off remote/WAN administration and Telnet if present, prefer the HTTPS "
        "admin page, and install firmware updates. DormShield probes only your own "
        "gateway to check how its admin page is exposed.",
    ),
    "vpn": Topic(
        title="VPN - a private tunnel through a shared network",
        what="A VPN encrypts your traffic and sends it through a server elsewhere, so "
        "the local network sees only an encrypted tunnel instead of your individual "
        "connections.",
        why_it_matters="On dorm or cafe Wi-Fi, a VPN stops neighbours from snooping on "
        "unencrypted traffic and hides which sites you look up from the local network. "
        "It does not make you anonymous, and it does not fix services you expose on "
        "your own computer - those stay reachable on the local network.",
        what_to_do="Use a reputable VPN on networks you do not control, especially for "
        "banking and school accounts. Keep fixing exposed services too - a VPN is a "
        "tunnel, not a shield for open doors.",
    ),
    "public-wifi": Topic(
        title="Public Wi-Fi - assume the room is listening",
        what="Dorm, cafe, and airport Wi-Fi are shared networks: your device sits on the "
        "same network as dozens or hundreds of strangers' devices.",
        why_it_matters="Others on the network can see any unencrypted traffic, probe "
        "services your computer exposes (file sharing, dev servers, databases), and "
        "set up look-alike access points. Most modern sites use HTTPS, which helps a "
        "lot - but your exposed services are still your problem.",
        what_to_do="Set the network profile to Public so file sharing stays off, keep "
        "your firewall on, close services you are not using, prefer HTTPS sites, and "
        "use a VPN for sensitive accounts. Run DormShield's scan to see what your "
        "computer is offering the room.",
    ),
}

# Friendly aliases so beginners do not need the exact keyword.
TOPIC_ALIASES = {
    "file-sharing": "smb",
    "filesharing": "smb",
    "remote-desktop": "rdp",
    "wifi": "public-wifi",
    "wi-fi": "public-wifi",
    "public_wifi": "public-wifi",
    "gateway": "router",
}


def lookup_topic(name):
    """Return the Topic for ``name`` (case-insensitive, aliases allowed), or None."""
    key = name.strip().lower()
    key = TOPIC_ALIASES.get(key, key)
    return TOPICS.get(key)
