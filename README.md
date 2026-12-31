# DormShield

**Your dorm network has hundreds of strangers on it. DormShield checks what
your own computer is offering them - and explains it in plain English.**

DormShield is a self-audit tool for students living on shared networks:
dorms, apartments, Greek houses, co-ops. It looks at your own machine, your
own router, and your own DNS settings, then explains every finding the way a
helpful friend would - what it is, why it matters on a shared network, and
one concrete thing to do about it. No jargon without an explanation, no fake
security scores, no percentages. Just honest counts: "2 things to fix,
4 to check, 3 fine."

Built for **Cosmo Hacks** (theme: *Tech for Student or Community Life*),
College+ division.

## Why this fits the theme

Student life now runs on shared networks nobody chose: dorm Wi-Fi with
hundreds of strangers, apartment routers with factory passwords, class
projects bound to every interface by default. DormShield is built for
exactly that life. It audits the one machine a student actually controls,
teaches bind scope and DNS in plain English instead of jargon, refuses to
scan neighbours (consent is a feature, not a footnote), and - through the
`community` command - turns roommates' voluntary self-audits into a
shared picture of the floor's exposure and a short list of fixes worth
doing together. Student life is the setting; community life is the
mechanism.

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
python3 -m dormshield scan --demo iot # IoT-heavy apartment sample
python3 -m dormshield scan --demo locked  # locked-down laptop sample
python3 -m dormshield scan --html report.html   # also write an HTML report
python3 -m dormshield scan --save before.json   # save an export for later
python3 -m dormshield verify before.json        # re-check flagged items
python3 -m dormshield scan --diff before.json   # what changed since then?
python3 -m dormshield community --demo          # shared-dorm summary (sample)
python3 -m dormshield community --demo-diff     # dorm before/after (sample)
python3 -m dormshield explain telnet  # plain-English explainer cards
python3 -m dormshield fix-guide telnet  # exact fix steps per OS (read-only)
python3 -m dormshield fix-guide 2375 --os windows  # by port, one OS
```

`explain` has a plain-English card for every service DormShield knows,
plus `router`, `vpn`, `public-wifi`, `ports`, `loopback`, and `firewall`.
Aliases work (`wifi`, `upnp`, `bonjour`, `remote desktop`), and so does
any port number from a finding: `python3 -m dormshield explain 5353`.

`fix-guide` goes one step further for the findings students actually
hit - Docker, Jupyter, and Ollama exposure, Telnet, SMB file sharing, a
firewall that is off, and DNS surprises. It prints an exact, ordered
walkthrough per operating system (macOS, Windows, Linux; `--os` narrows
it to one), by topic, alias, or port number. DormShield itself changes
nothing: it prints the steps, you read them, decide, and run or click
each one yourself. Every guide ends with how to verify the fix landed.

### Share it as one file

Build the single-file zipapp and send that one file to a roommate:

```sh
python3 scripts/build_zipapp.py
python3 dist/dormshield.pyz scan
```

The build packs only the `dormshield` package, verifies the archive by
running its labelled demo scan, and prints its size and SHA-256. The
recipient needs Python 3.10+ only - no installation and no dependencies.

## What a scan checks

1. **Listening services on your computer, TCP and UDP.** Read directly
   from the operating system, no privileges needed: `/proc/net` on Linux,
   `lsof` on macOS, `netstat -ano` on Windows. Each service is matched
   against a plain-English knowledge base (FTP, SSH, Telnet, DNS,
   HTTP/HTTPS, SMB file sharing, Docker API, MySQL, Remote Desktop,
   PostgreSQL, VNC, Redis, AirPlay, Chromecast, dev servers on 8080,
   Jupyter, Ollama, Minecraft, MongoDB; over UDP: DHCP, TFTP, NTP,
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
   unfamiliar server worth questioning - whether resolution works, and a
   second-signal check: the same test name asked of a well-known public
   resolver, with differing answers reported carefully (CDNs and network
   filtering can differ innocently; hijacking looks the same, so it is
   flagged as worth a look, never as an accusation).
5. **Your computer's host firewall.** DormShield reads the operating
   system's own state where it can: `socketfilterfw` on macOS,
   `netsh advfirewall` profile states on Windows, and ufw/firewalld
   evidence on Linux. On, partly on, off, and unknown are reported as
   different things. Linux evidence is deliberately modest: inactive
   ufw/firewalld does not prove nftables or a custom packet filter is
   absent, and a config file saying "enabled" is not treated as proof
   that the firewall is currently active.

Findings are grouped **FIX / CHECK / OK / INFO**, each with an explanation
and a concrete next step. Every report opens with a non-numeric posture
line ("Needs attention - 2 fixes pending") and inline **confidence
notes**: what the scan could not verify on this OS, stated in the output
itself rather than buried here.

## Fix it, then prove it: verify and diff

```sh
python3 -m dormshield scan --save before.json   # before fixing anything
# ... turn Telnet off, bind the dev server to loopback ...
python3 -m dormshield verify before.json        # fixed / improved / still open
python3 -m dormshield scan --diff before.json   # "2 fixes -> 0 fixes"
```

`verify` re-checks only the items the saved scan flagged, so the loop is
audit -> fix -> confirm, not audit -> forget.

## Community: roommates, voluntarily

```sh
# Each student runs this on their own machine and shares the file:
python3 -m dormshield scan --save my-scan.json
# Then anyone can merge the exports:
python3 -m dormshield community --labels Alex,Sam,Jo alex.json sam.json jo.json
```

The summary shows shared patterns ("SMB file sharing flagged for 2 of
3"), per-student posture, and fixes worth doing together. Nobody scans
anybody: exports are voluntary, labels are chosen by the people sharing,
and the output talks about patterns, not rankings. Try it with
`community --demo` (three labelled sample exports).

A week later, the same students share fresh exports and the floor can
prove it got quieter:

```sh
python3 -m dormshield community --labels Alex,Sam,Jo \
    --before alex1.json sam1.json jo1.json \
    --after  alex2.json sam2.json jo2.json
```

The snapshot diff matches students by label and shows group counts
moving ("7 fixes -> 2 fixes"), patterns resolved / newly flagged /
still flagged, and each student's movement. Students who shared only
once are reported as joined or left, never silently dropped. Try it
with `community --demo-diff` (labelled sample exports, before and
after).

## Sample output

Real output from `python3 -m dormshield scan --demo dorm` (the demo runs a
fictional first-semester dorm laptop through the exact same pipeline as a
real scan, and labels itself SAMPLE DATA everywhere). Full terminal
transcript: [docs/demo-transcript.txt](docs/demo-transcript.txt).
Generated HTML report: [docs/demo-report.html](docs/demo-report.html)
(open it in a browser; it is self-contained, no external assets).

```
DormShield 1.4.0 - dorm network self-audit
Checks only your own computer, router, and DNS settings. It never scans other
people's devices.

*** SAMPLE DATA - demo scenario, not a real scan of this machine ***

Overall posture: Needs attention - 2 fixes pending.
Summary: 2 things to fix, 4 to check, 3 fine, 4 for info.
How listeners were found: sample data (no real machine was checked).

Confidence notes (what this scan could not verify):
- This is the 'dorm' sample scenario. No real machine was checked; run without
  --demo to audit this computer.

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
    door. The program holding this door is 'smbd' (process 1044).
    Do: Turn off file sharing if you do not use it. If you need it, share
    only specific folders, require a password, and keep your system updated.
```

## Honest limits

- **macOS/Windows parsers are fixture-tested, not yet field-tested.**
  A one-command field-test kit exists for exactly this. On a real Mac,
  `python3 scripts/field_test.py` captures the actual `lsof` output,
  routing/DNS facts, and a full scan into one redacted text file
  (usernames, home path, hostname, MAC addresses removed). The same
  flow is prepared for Windows - `py -3 scripts\field_test.py` in
  PowerShell or cmd captures `netstat`, firewall profile states,
  `ipconfig`, DNS servers, and the route table in the same format -
  but no real Windows machine has run it yet, so the Windows path
  remains fixture-tested only until a capture comes back. Reviewed
  captures dropped into `tests/fixtures/` are replayed through the
  parsers by the test suite automatically.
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
- **Firewall evidence has edges.** The macOS and Windows firewall
  parsers are fixture-tested until the field-test capture comes back
  from real hardware. Windows profile states do not tell DormShield
  which profile the current network uses, so mixed profiles are a
  CHECK, not a promise. On Linux, DormShield checks ufw/firewalld
  evidence only; nftables, iptables, or a custom packet filter may
  still be active when it reports "no active host firewall detected."
  It also does not audit every firewall rule or allowed app.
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
- **The DNS second signal can disagree innocently.** CDNs answer
  differently by location and some dorm networks block or rewrite
  outside DNS. Differing answers are reported as "worth a look" with
  those explanations attached, never as proof of hijacking.
- **Community summaries trust the exports.** DormShield cannot verify a
  shared export really came from that student's machine, and exports
  contain open ports and program names - share them with people you
  trust, and use labels you are comfortable with. Snapshot diffs match
  students by label, so the same person must use the same label both
  times; a renamed label reads as one student leaving and another
  joining.
- **It cannot fix things for you.** Every finding ends with a concrete step
  *you* take - deliberately. Understanding the fix is the point.
  `fix-guide` prints exact per-OS steps but executes none of them, and
  menu names can differ slightly between OS versions; read each step
  before running it, especially the ones needing an administrator
  password.

## Development

```sh
python3 -m unittest discover   # 132 tests, no network touched
```

Tests use fixture data for `/proc`, `lsof`, and `netstat` parsing
(including malformed, truncated, localized, and permission-denied
output), seeded mutation fuzzing of those parsers (1,500 mutants each:
never crash, never invent a listener), bind-scope classification, UDP
findings, process-owner mapping against a fake `/proc` tree,
explain-card and fix-guide coverage, DNS/router findings and the
second-signal comparison, firewall parsers/collectors/findings,
verify/diff/community and community snapshot diffs over saved exports,
field-test capture redaction and fixture replay (macOS and Windows
sample captures), all three report formats, the CLI, and the
single-file zipapp build. The three demo scenarios double as
end-to-end fixtures.

## AI-use disclosure

DormShield was designed and directed by Julian for Cosmo Hacks, and its code
was written with AI assistance during the official build window
(December 19, 2026 - January 18, 2027). AI tools were used to draft and
implement the code from Julian's product brief; Julian reviewed the result,
runs it, and can explain how it works. No code was carried over from any
previous project - this is a new codebase created for this hackathon.

## License

MIT - see [LICENSE](LICENSE).
