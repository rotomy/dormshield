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
    2375: ServiceInfo(
        name="Docker API (container control)",
        what="The Docker API lets programs create, start, stop, and inspect "
        "containers on this computer.",
        why="The plain Docker API on port 2375 has no login. Anyone who can "
        "reach it can start a container with access to your files, which is "
        "effectively full control of the computer.",
        severity_exposed="fix",
        fix="Stop exposing the Docker API on the network. Use the local "
        "Docker socket or SSH context instead; if remote access is truly "
        "required, use authenticated TLS on port 2376 and restrict who can "
        "connect.",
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
    7000: ServiceInfo(
        name="AirPlay receiver",
        what="AirPlay lets Apple devices send music, video, or a mirrored "
        "screen to this computer or display.",
        why="On a dorm network, nearby students may discover the receiver "
        "and try to play media or mirror a screen to it. Depending on the "
        "password setting, that can be an unwelcome interruption and can "
        "reveal the device name.",
        severity_exposed="check",
        fix="If you do not use AirPlay here, turn the receiver off. If you "
        "do, require a password or allow only people on the same network "
        "whom you trust, rather than everyone nearby.",
    ),
    8008: ServiceInfo(
        name="Chromecast control service",
        what="Port 8008 is used by Chromecast and Google TV devices for "
        "setup and control information.",
        why="Other devices on the dorm network can discover the display and "
        "may learn its name or try to control casting. A shared network "
        "makes 'anyone nearby can cast' a much larger group than intended.",
        severity_exposed="check",
        fix="If this is not a display you meant to share, turn casting off. "
        "On a shared display, use the device's guest or PIN controls when "
        "available and give it a name that does not identify your room.",
    ),
    8009: ServiceInfo(
        name="Chromecast casting service",
        what="Port 8009 carries the encrypted control channel used to start "
        "and manage Chromecast sessions.",
        why="Encryption protects the session contents, but the service still "
        "announces a cast target to the dorm network. Without suitable "
        "device settings, neighbours may be able to start or interrupt "
        "playback.",
        severity_exposed="check",
        fix="Turn casting off if you do not use it here. Otherwise use the "
        "display's PIN or guest controls when available, and avoid a device "
        "name that identifies you or your room.",
    ),
    8888: ServiceInfo(
        name="Jupyter notebook server",
        what="Jupyter lets you write and run Python and other code in a web "
        "browser, usually for classes, data analysis, and experiments.",
        why="A notebook is not just a document: running its cells executes "
        "code on this computer. If the server has no token or password, or "
        "the login link leaks, someone on the dorm network may get the same "
        "code-running power you have.",
        severity_exposed="fix",
        fix="Stop Jupyter when you are done. While working, bind it to "
        "127.0.0.1 (for example --ip=127.0.0.1) and keep token or password "
        "authentication on. Never share the login link with the floor.",
    ),
    11434: ServiceInfo(
        name="Ollama local AI API",
        what="Ollama runs AI models on this computer and offers them to "
        "programs through a local web-style API.",
        why="The API is designed for your own programs and does not provide "
        "a normal user login. Exposed to the dorm network, other people "
        "can spend your computer's time and memory running models, and may "
        "be able to manage downloaded models depending on the setup.",
        severity_exposed="fix",
        fix="Keep Ollama bound to 127.0.0.1 unless you deliberately need "
        "another device to use it. If you share it, put it behind a "
        "password-protected, encrypted proxy and turn it off afterwards.",
    ),
    25565: ServiceInfo(
        name="Minecraft server",
        what="A Minecraft server hosts a shared world that other players "
        "join from their own copies of the game.",
        why="That may be exactly what you intended for friends, but the "
        "whole dorm network can also find the world. Without a whitelist, "
        "strangers can join, grief builds, or abuse server plugins and "
        "operator mistakes.",
        severity_exposed="check",
        fix="If the world is only for you, bind it to 127.0.0.1 or stop the "
        "server. If friends play, enable the whitelist, keep online mode "
        "on, back up the world, and update the server and plugins.",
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
    "ftp": Topic(
        title="FTP - file transfer without a lock",
        what="FTP (port 21) is a 1970s protocol for copying files between computers. "
        "It still appears on old servers, cameras, and some class setups.",
        why_it_matters="FTP sends your username, password, and files as plain text. "
        "On a dorm network, anyone capturing traffic can read all three. There is no "
        "setting that makes FTP safe on a shared network.",
        what_to_do="Turn FTP off. Use SFTP (file transfer over SSH) or a normal cloud "
        "drive instead - both encrypt everything.",
    ),
    "http": Topic(
        title="HTTP - web pages anyone can read",
        what="HTTP (port 80) is how browsers fetch web pages. If your computer is "
        "listening on port 80, it is running a web server - perhaps a class project "
        "or a forgotten test server.",
        why_it_matters="HTTP is not encrypted: pages, passwords typed into them, and "
        "files the server shares can be read or changed by others on the dorm network. "
        "A forgotten server also stops receiving security updates.",
        what_to_do="Stop the server when you are done, or bind it to 127.0.0.1 so only "
        "this computer can reach it. For anything real, use HTTPS.",
    ),
    "https": Topic(
        title="HTTPS - web pages with encryption",
        what="HTTPS (port 443) is HTTP wrapped in encryption. It is what the padlock "
        "in your browser means. Listening on 443 means your computer runs an "
        "encrypted web server.",
        why_it_matters="The encryption is good - neighbours cannot read the traffic. "
        "The remaining question is whether you meant to run a server at all. A server "
        "you forgot about is a server nobody patches.",
        what_to_do="No action if you set it up on purpose and keep it updated. If you "
        "do not recognise it, find the program (DormShield names it when it can) and "
        "turn it off.",
    ),
    "mysql": Topic(
        title="MySQL - a database with a front door",
        what="MySQL (port 3306) is a database: it stores structured data for apps and "
        "websites. Students often install it for a class project and forget it is "
        "running.",
        why_it_matters="Databases hold the good stuff - accounts, messages, project "
        "data. Exposed databases are probed automatically, and a dorm network gives "
        "every device on the floor a clear path to yours.",
        what_to_do="Make MySQL listen on 127.0.0.1 only (bind-address = 127.0.0.1 in "
        "its config) so only programs on this computer can reach it. Your class "
        "project will work exactly the same.",
    ),
    "postgresql": Topic(
        title="PostgreSQL - the other database",
        what="PostgreSQL (port 5432) is a database like MySQL, popular in web "
        "development courses. It stores your app's data and answers queries from "
        "your code.",
        why_it_matters="Same story as any exposed database: automated attacks, "
        "password guessing, and data you care about, all reachable from the dorm "
        "network if it binds to all interfaces.",
        what_to_do="Set listen_addresses = 'localhost' in postgresql.conf and restart "
        "it. Local development is unaffected; the dorm network is locked out.",
    ),
    "vnc": Topic(
        title="VNC - remote screen sharing, weak lock",
        what="VNC (port 5900) lets someone view and control your computer's screen "
        "from another device. It predates modern remote-desktop tools.",
        why_it_matters="VNC passwords are often short, and its encryption is weak or "
        "off by default. Whoever gets in sees everything you see - messages, "
        "documents, logged-in accounts.",
        what_to_do="Turn VNC off when you are not using it. If you need remote "
        "access, tunnel it through SSH or a VPN instead of leaving it open to the "
        "dorm network.",
    ),
    "redis": Topic(
        title="Redis - the database that trusts everyone",
        what="Redis (port 6379) is a fast in-memory database web apps use for "
        "caching and queues. It was designed for trusted networks.",
        why_it_matters="Redis often has no password at all. An exposed Redis can be "
        "read, wiped, or used as a stepping stone into the computer - and scanners "
        "look for exactly this, constantly.",
        what_to_do="Set 'bind 127.0.0.1' and a requirepass password in redis.conf, "
        "then restart Redis. Local apps keep working; the network does not get in.",
    ),
    "mongodb": Topic(
        title="MongoDB - documents behind a door",
        what="MongoDB (port 27017) is a database that stores documents instead of "
        "tables. It is a favourite in web-development courses and hackathon projects.",
        why_it_matters="Exposed MongoDB instances with no password have been wiped "
        "by ransom bots for years: pay up or lose the data. A dorm network is an "
        "easy path in for those bots.",
        what_to_do="Set bindIp: 127.0.0.1 in mongod.conf and enable authentication, "
        "then restart MongoDB.",
    ),
    "dev-server": Topic(
        title="Dev servers - your class project, visible to the floor",
        what="Port 8080 (and friends like 3000, 5000, 5173) is where development web "
        "servers live: the 'npm run dev' or 'python -m http.server' you started for "
        "a class project.",
        why_it_matters="Dev servers are built for convenience, not safety. They show "
        "error pages with file paths, accept uploads, and often have no login - and "
        "many bind to all interfaces by default, so the whole dorm can browse your "
        "unfinished project and its files.",
        what_to_do="Bind to 127.0.0.1 while you work (for example --host 127.0.0.1), "
        "and stop the server when you are done. If a teammate must see it, share "
        "deliberately and briefly, not by default forever.",
    ),
    "airplay": Topic(
        title="AirPlay - sending your screen to a nearby display",
        what="AirPlay (often TCP port 7000) lets an iPhone, iPad, or Mac "
        "send music, video, photos, or a mirrored screen to a receiver "
        "such as a TV, speaker, or another Mac.",
        why_it_matters="Discovery is convenient at home and awkward in a "
        "dorm: the receiver may be visible to a whole floor. Depending on "
        "its settings, neighbours could play media, mirror a screen, or "
        "interrupt what you are watching. The device name can also tell "
        "people whose display it is.",
        what_to_do="Turn the AirPlay receiver off if you do not use it. If "
        "you do, require a password or limit access to trusted people, and "
        "choose a device name that does not identify your room.",
    ),
    "chromecast": Topic(
        title="Chromecast - a cast button for the network",
        what="Chromecast and Google TV devices use ports such as 8008 and "
        "8009 so phones and browsers can discover the display and control "
        "what plays on it.",
        why_it_matters="Casting assumes the local network is friendly. Dorm "
        "Wi-Fi is not: many strangers share it, so a display that accepts "
        "anyone nearby may accept the whole floor. Even when playback is "
        "protected, the device name can identify the owner or room.",
        what_to_do="Turn casting off on a private display you do not share. "
        "For a shared display, use PIN or guest controls when the device "
        "offers them and pick a neutral device name.",
    ),
    "jupyter": Topic(
        title="Jupyter - a notebook that runs code",
        what="Jupyter (often port 8888) is a browser-based notebook for "
        "classes and data work. Its cells do not merely display code; "
        "running a cell executes that code on the computer hosting it.",
        why_it_matters="That makes an exposed Jupyter server much more "
        "serious than an exposed web page. With no token or password, or "
        "with a leaked login link, someone on the dorm network could run "
        "commands as you and read or change your files.",
        what_to_do="Bind Jupyter to 127.0.0.1 while you work, keep token or "
        "password authentication enabled, and stop the server when you "
        "finish. Treat its login link like a password.",
    ),
    "ollama": Topic(
        title="Ollama - local AI models with an API",
        what="Ollama (port 11434) downloads and runs AI models on your own "
        "computer. Your programs talk to it through a simple local API, "
        "which is handy for coursework and experiments.",
        why_it_matters="The API is meant for trusted local programs, not "
        "for a dorm full of strangers, and it does not provide a normal "
        "user login. Exposed, other people can use your processor, memory, "
        "and downloaded models, and may be able to manage those models.",
        what_to_do="Keep Ollama on 127.0.0.1. If another device truly needs "
        "it, place it behind an encrypted, password-protected proxy, share "
        "it briefly, and turn the sharing off afterwards.",
    ),
    "minecraft": Topic(
        title="Minecraft server - a world with an address",
        what="A Minecraft server (default port 25565) hosts a shared world. "
        "Players connect to its address, explore, build, and interact "
        "under rules set by the server owner.",
        why_it_matters="Friends joining is the point; the whole dorm "
        "finding the world may not be. Without a whitelist, strangers can "
        "join and grief builds. Outdated servers and plugins can also turn "
        "a game into a way into the host computer.",
        what_to_do="For solo play, bind the server to 127.0.0.1 or stop it. "
        "For friends, enable the whitelist, keep online mode on, back up "
        "the world, and keep the server and plugins updated.",
    ),
    "docker": Topic(
        title="Docker API - remote control for containers",
        what="Docker runs containers: packaged programs with their own "
        "files and settings. Its API (plain HTTP on port 2375, or "
        "authenticated TLS on 2376) lets programs create and control "
        "those containers.",
        why_it_matters="Port 2375 has no login. Anyone who can reach it "
        "can ask Docker to start a container with access to host files, "
        "which is effectively full control of the computer. This is one "
        "of the most dangerous services to expose on a dorm network.",
        what_to_do="Never expose port 2375. Use Docker's local socket or "
        "an SSH context. If remote access is unavoidable, use TLS with "
        "client certificates on 2376 and restrict the source addresses.",
    ),
    "dhcp": Topic(
        title="DHCP - who hands out network addresses",
        what="When your laptop joins Wi-Fi, DHCP gives it a network address and tells "
        "it where the router and DNS are. The router is the DHCP server (UDP port "
        "67); your computer is the client (UDP port 68).",
        why_it_matters="Your computer listening as a client is completely normal. "
        "Your computer acting as a server is not: a second DHCP server can hand "
        "neighbours wrong settings and redirect their traffic through you.",
        what_to_do="Client: nothing, it is supposed to be there. Server: turn it off "
        "- it usually comes from a hotspot or virtual-machine sharing feature.",
    ),
    "tftp": Topic(
        title="TFTP - file transfer with no questions asked",
        what="TFTP (UDP port 69) is a bare-bones file-copy service used to update "
        "routers, switches, and other network gear.",
        why_it_matters="TFTP has no passwords and no encryption. If your computer "
        "serves TFTP to the dorm network, anyone can read or write the files it "
        "offers.",
        what_to_do="Run TFTP only while you are actively updating a device, then "
        "turn it off.",
    ),
    "ntp": Topic(
        title="NTP - keeping clocks honest",
        what="NTP (UDP port 123) synchronises computer clocks. Your system asks time "
        "servers what time it is so timestamps, logins, and certificates work.",
        why_it_matters="The built-in time service listening is normal. It only "
        "becomes a problem if your computer answers time queries from the whole "
        "network, which can be abused to amplify attacks on others.",
        what_to_do="Leave the built-in service alone. If you installed an NTP server "
        "yourself, restrict it to this computer.",
    ),
    "netbios": Topic(
        title="NetBIOS - old Windows name tags",
        what="NetBIOS (UDP port 137) is the legacy Windows system for finding "
        "computers by name on a local network. It announces your computer's name "
        "and workgroup.",
        why_it_matters="It tells every device on the dorm network who you are and "
        "answers their questions. Modern Windows networking does not need it, so it "
        "is pure exposure.",
        what_to_do="Disable NetBIOS over TCP/IP in your adapter settings and set the "
        "network profile to Public.",
    ),
    "snmp": Topic(
        title="SNMP - device management with known passwords",
        what="SNMP (UDP port 161) lets network managers monitor and configure "
        "routers, printers, and servers - temperatures, traffic, settings.",
        why_it_matters="SNMP traditionally uses community strings as passwords, and "
        "the factory defaults are 'public' and 'private' - printed in every manual. "
        "Exposed SNMP can leak device details or allow reconfiguration.",
        what_to_do="Turn SNMP off unless you manage the device with it. If you keep "
        "it, change the community strings and prefer SNMPv3 with authentication.",
    ),
    "ssdp": Topic(
        title="SSDP / UPnP - devices introducing themselves",
        what="SSDP (UDP port 1900) is how UPnP devices find each other: media "
        "servers, smart TVs, consoles, and routers announcing 'here I am, here is "
        "what I do'.",
        why_it_matters="It broadcasts what your device is to the whole dorm network. "
        "UPnP on a router goes further: apps can ask it to open ports into your "
        "devices without ever asking you.",
        what_to_do="Turn UPnP/SSDP off in apps and devices you do not use for media "
        "sharing. On your own router, disabling UPnP is a good default.",
    ),
    "mdns": Topic(
        title="mDNS / Bonjour - Apple device discovery",
        what="mDNS (UDP port 5353) lets devices find each other by name without a "
        "server. AirPlay, printers, and Mac file sharing all use it; Apple calls "
        "it Bonjour.",
        why_it_matters="Your laptop announces its name and the services it offers "
        "to everyone on the dorm network. That is normal for Apple devices, but it "
        "is worth knowing your machine is introducing itself to the floor.",
        what_to_do="No action needed on a Mac - it is built in. Turning off AirPlay "
        "and sharing features you do not use reduces what gets announced.",
    ),
    "llmnr": Topic(
        title="LLMNR - asking the room who is who",
        what="LLMNR (UDP port 5355) is a Windows fallback: when DNS does not know a "
        "computer's name, Windows asks every device on the local network instead.",
        why_it_matters="Anyone can answer. An attacker on the dorm network can "
        "pretend to be the file server you asked for and harvest your Windows login "
        "attempt. It is a classic shared-network trick.",
        what_to_do="Disable LLMNR in Windows settings, or set the network profile "
        "to Public, and rely on normal DNS.",
    ),
    "ports": Topic(
        title="Ports - numbered doors on your computer",
        what="A port is a numbered door (0-65535) that a program listens on. Web "
        "servers use 80/443, SSH uses 22, databases have their own. TCP ports are "
        "conversations with delivery confirmation; UDP ports are postcards - fast, "
        "no confirmation, used for discovery and DNS.",
        why_it_matters="Every listening port is a door someone can knock on. What "
        "matters is who can reach the door (loopback = only you; all interfaces = "
        "the whole dorm network) and what is behind it.",
        what_to_do="Run DormShield's scan to see your doors. Close programs you do "
        "not use, and bind the rest to 127.0.0.1. Try 'explain loopback' next.",
    ),
    "loopback": Topic(
        title="Loopback vs all interfaces - the whole lesson",
        what="When a program starts listening, it chooses an address. Loopback "
        "(127.0.0.1, or ::1) means only this computer can connect. All interfaces "
        "(0.0.0.0, or ::) means every network the computer joins - including dorm "
        "Wi-Fi - can connect.",
        why_it_matters="The same database is a tool on loopback and an invitation "
        "on all interfaces. Most 'hacked in the dorm' stories are not exotic: a "
        "service bound wide open by default, found by a neighbour's scan.",
        what_to_do="Prefer loopback for databases, dev servers, and admin tools. "
        "Most programs have a bind/host setting: 127.0.0.1 is the safe value. "
        "DormShield's scan shows you which choice each of your services made.",
    ),
    "firewall": Topic(
        title="Firewall - the bouncer for your doors",
        what="A firewall decides which incoming connections your computer accepts. "
        "Windows, macOS, and Linux all ship with one; 'Public network' profiles "
        "make it stricter.",
        why_it_matters="A firewall is a second line of defence: even if a service "
        "binds to all interfaces, the firewall can refuse the dorm network. But it "
        "only helps if it is on, and apps you allowed once stay allowed.",
        what_to_do="Keep the firewall on, set dorm Wi-Fi to Public, and review the "
        "allowed-apps list now and then. Still fix exposed services - a bouncer is "
        "not a substitute for locking doors.",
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
    "postgres": "postgresql",
    "mongo": "mongodb",
    "upnp": "ssdp",
    "bonjour": "mdns",
    "web-server": "http",
    "devserver": "dev-server",
    "bind": "loopback",
    "bind-scope": "loopback",
    "port": "ports",
    "cast": "chromecast",
    "google-cast": "chromecast",
    "google-tv": "chromecast",
    "jupyter-notebook": "jupyter",
    "notebook": "jupyter",
    "local-ai": "ollama",
    "minecraft-server": "minecraft",
    "docker-api": "docker",
}

# Every knowledge-base service also answers to its port number, so
# "explain 23" and "explain 5353" work for beginners who only have
# the number from a scan finding.
PORT_TOPICS = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 67: "dhcp",
    68: "dhcp", 69: "tftp", 80: "http", 123: "ntp", 137: "netbios",
    139: "smb", 161: "snmp", 443: "https", 445: "smb", 1900: "ssdp",
    2375: "docker", 3306: "mysql", 3389: "rdp", 5353: "mdns",
    5355: "llmnr", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    7000: "airplay", 8008: "chromecast", 8009: "chromecast",
    8080: "dev-server", 8888: "jupyter", 11434: "ollama",
    25565: "minecraft", 27017: "mongodb",
}


def lookup_topic(name):
    """Return the Topic for ``name`` (case-insensitive, aliases allowed), or None."""
    key = name.strip().lower().replace(" ", "-")
    key = TOPIC_ALIASES.get(key, key)
    if key.isdigit():
        key = PORT_TOPICS.get(int(key), key)
    return TOPICS.get(key)
