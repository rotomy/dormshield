# DormShield

**Your dorm network has hundreds of strangers on it. DormShield checks what
your own computer is offering them - and explains it in plain English.**

DormShield is a self-audit tool for students living on shared networks:
dorms, apartments, Greek houses, co-ops. It looks at your own machine, your
own router, and your own DNS settings, then explains every finding the way a
helpful friend would - what it is, why it matters on a shared network, and
one concrete thing to do about it. No jargon without an explanation, no fake
security scores, no percentages. Just honest counts: "2 things to fix,
3 to check, 2 fine."

Built for **Cosmo Hacks** (theme: *Tech for Student or Community Life*),
College+ division.

## The boundary: it never scans other people

Most network tools scan *other* devices. DormShield deliberately does not.
It only ever checks:

- services listening on **your own computer**,
- **your own router/gateway** (a handful of well-known admin ports),
- **your own DNS settings**.

That boundary is built into the design, not a warning you click past. On a
shared dorm network, scanning your neighbours is rude at best and a
residence-hall policy violation at worst - and it is also unnecessary. The
machine you can actually fix is your own.

## The core idea: who can reach this service?

Every program that accepts network connections chooses an address to
"bind" to. That choice is the whole ballgame on a dorm network:

- **Loopback only** (`127.0.0.1`) - only this computer can reach it. Safe.
- **All interfaces** (`0.0.0.0`) - everyone on your dorm network can reach
  it. Sometimes intended, often a default nobody questioned.

A database bound to loopback is a tool. The same database bound to all
interfaces is an invitation. DormShield finds every listening service,
classifies its bind scope, and teaches you the difference with your own
machine as the example.

## Quick start

Requires Python 3.10+. Zero dependencies - standard library only. No sudo,
no installation step:

```sh
git clone <this-repo>
cd dormshield

python3 -m dormshield scan            # audit this computer
python3 -m dormshield scan --demo     # sample dorm scenario (labelled SAMPLE DATA)
python3 -m dormshield scan --html report.html   # also write an HTML report
python3 -m dormshield scan --json     # machine-readable output
python3 -m dormshield explain telnet  # plain-English explainer cards
```

`explain` has a plain-English card for every service DormShield knows,
plus `router`, `vpn`, `public-wifi`, `ports`, `loopback`, and `firewall`.
Aliases work (`wifi`, `upnp`, `bonjour`, `remote desktop`), and so does
any port number from a finding: `python3 -m dormshield explain 5353`.

## What a scan checks

1. **Listening services on your computer, TCP and UDP.** Read directly
   from the operating system, no privileges needed: `/proc/net` on Linux,
   `lsof` on macOS, `netstat -ano` on Windows. Each service is matched
   against a plain-English knowledge base (FTP, SSH, Telnet, DNS,
   HTTP/HTTPS, SMB file sharing, MySQL, Remote Desktop, PostgreSQL, VNC,
   Redis, dev servers on 8080, MongoDB; over UDP: DHCP, TFTP, NTP,
   NetBIOS, SNMP, SSDP/UPnP, mDNS, LLMNR; and anything unknown).
   Severity depends on bind scope: Telnet on loopback is a curiosity;
   Telnet on all interfaces is a **FIX**. Normal UDP citizens like mDNS
   and the DHCP client are labelled as such, not alarm-belled. Where the
   OS allows it, every finding also names the program holding the door
   ("the program holding this door is 'python3'"), or says plainly that
   it could not be identified.
2. **Your network basics.** Your address and subnet, and your gateway
   (router) address from the routing table.
3. **Your router's admin exposure.** DormShield probes only your own
   gateway on ports 80/443/8080/23: Is the admin page plain HTTP? Is
   Telnet open on the router (a serious finding)? HTTPS-only is the goal.
4. **Your DNS settings.** Who provides your DNS - your router, a well-known
   public resolver (named: Cloudflare, Google, Quad9, OpenDNS), or an
   unfamiliar server worth questioning - and whether resolution works.

Findings are grouped **FIX / CHECK / OK / INFO**, each with an explanation
and a concrete next step.

## Sample output

Real output from `python3 -m dormshield scan --demo` (the demo runs a
fictional first-semester dorm laptop through the exact same pipeline as a
real scan, and labels itself SAMPLE DATA everywhere):

```
DormShield 1.1.0 - dorm network self-audit
Checks only your own computer, router, and DNS settings. It never scans other
people's devices.

*** SAMPLE DATA - demo scenario, not a real scan of this machine ***

Summary: 2 things to fix, 4 to check, 2 fine, 4 for info.
How listeners were found: sample data (no real machine was checked).

== Fix these (2) ==

[FIX] Telnet (old remote login) (port 23) is reachable from your whole network
    Telnet is the ancestor of SSH: it lets someone log in to this computer
    remotely. It is bound to 0.0.0.0, so everyone on your dorm network can
    reach it. Telnet sends everything, including your password, as plain
    readable text. On a dorm network that is an open invitation. The program
    holding this door is 'inetd' (process 812).
    Do: Turn Telnet off completely. Use SSH instead - it does the same job
    with encryption.

[FIX] SMB file sharing (port 445) is reachable from your whole network
    SMB is how Windows-style file and printer sharing works. It is bound to
    0.0.0.0, so everyone on your dorm network can reach it. SMB has a long
    history of serious security holes - the WannaCry worm spread through it.
    On a dorm network, hundreds of strangers' computers can knock on this
    door.
    Do: Turn off file sharing if you do not use it. If you need it, share
    only specific folders, require a password, and keep your system updated.
```

## Honest limits

- **macOS/Windows parsers are fixture-tested, not yet field-tested.**
  Listening services are read from `/proc` on Linux (exact, instant),
  parsed from `lsof` output on macOS, and from `netstat -ano` on Windows.
  The lsof/netstat parsers are unit-tested against recorded sample output
  in the real formats, but this build was developed on Linux - the first
  run on a real MacBook or Windows machine is still a field test. Program
  names may be truncated by the OS tools themselves (`lsof` shortens long
  names; Linux `comm` caps at 15 characters), and DormShield shows what
  the OS reported rather than inventing the rest. Only if none of
  /proc/lsof/netstat is available does it fall back to probing common
  ports on `127.0.0.1`, which can miss network-facing services - the
  report says so when that happens.
- **Program names are best-effort.** Without sudo, services owned by the
  system or another user may stay unidentified on Linux; Windows netstat
  shows a process id but no name. The report says which case you are in.
- **UDP means bound-and-waiting.** DormShield audits UDP services that
  are bound and waiting for packets. Connected UDP client sockets (your
  browser talking to a DNS server) are not doors and are not reported.
- **The gateway is sometimes a guess.** When the routing table cannot be
  read, DormShield assumes the usual `.1` address and labels it a guess in
  the report. The same goes for an assumed `/24` subnet.
- **A silent gateway is ambiguous.** If no admin port answers, admin access
  may be restricted (good) or the gateway address may differ (unknown).
  The report says both instead of guessing.
- **DormShield sees exposure, not exploitation.** It tells you which doors
  are open and why they matter. It does not test passwords, check patch
  levels, or judge whether a service is configured well inside.
- **It cannot fix things for you.** Every finding ends with a concrete step
  *you* take - deliberately. Understanding the fix is the point.

## Development

```sh
python3 -m unittest discover   # 58 tests, no network touched
```

Tests use fixture data for `/proc`, `lsof`, and `netstat` parsing,
bind-scope classification, UDP findings, process-owner mapping against a
fake `/proc` tree, explain-card coverage for every knowledge-base
service, DNS/router findings, all three report formats, and the CLI.
The demo scenario doubles as an end-to-end fixture.

## AI-use disclosure

DormShield was designed and directed by Julian for Cosmo Hacks, and its code
was written with AI assistance during the official build window
(December 19, 2026 - January 18, 2027). AI tools were used to draft and
implement the code from Julian's product brief; Julian reviewed the result,
runs it, and can explain how it works. No code was carried over from any
previous project - this is a new codebase created for this hackathon.

## License

MIT - see [LICENSE](LICENSE).
