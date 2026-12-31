# Devpost submission draft - DormShield

> Draft prepared 2026-12-31 for Julian's review and sign-off. This is
> text only; nothing here has been submitted. Bracketed items need
> Julian's confirmation or a final link before submission.

## Project name

DormShield

## Tagline

Your dorm network has hundreds of strangers on it. DormShield checks
what your own computer is offering them - and explains it in plain
English.

## Inspiration

Student life runs on shared networks nobody chose: dorm Wi-Fi with
hundreds of strangers, apartment routers with factory passwords, and
class projects that bind to every network interface by default. A
student can install a database for coursework, start a dev server, or
turn on file sharing for a roommate without ever being told that the
whole floor may now be able to reach it.

Most network tools answer that problem by scanning other people's
devices. DormShield starts from the opposite direction: the machine a
student can actually fix is their own. [Julian: add or approve any
personal sentence here; do not invent a roommate story.]

## What it does

DormShield is a self-audit tool for students living on shared networks.
It checks only:

- services listening on the student's own computer, over TCP and UDP;
- the student's own router/gateway admin exposure;
- the student's own DNS settings;
- the host firewall state, where the operating system exposes it.

Every finding is grouped as FIX, CHECK, OK, or INFO and explained in
plain English: what the service is, who can reach it, why that matters
on a dorm network, which program holds the door when the OS will say,
and one concrete next step. There are no fabricated security scores or
percentages - only honest counts and a non-numeric posture line.

The core lesson is bind scope. A database bound to loopback
(`127.0.0.1`) is a tool. The same database bound to all interfaces
(`0.0.0.0`) is an invitation to the floor. DormShield teaches that
difference using the student's own machine as the example.

It also closes the loop after the audit:

- `scan --save before.json` saves an export before fixing anything.
- `verify before.json` re-checks only the flagged items and reports
  fixed, improved, or still open.
- `scan --diff before.json` shows counts and items moving.
- `community` merges roommates' voluntary exports into a shared-dorm
  exposure summary. Nobody scans anybody; each student audits their
  own machine and chooses what to share. A snapshot diff
  (`community --before ... --after ...`) compares two sets of exports
  matched by label, so a floor can prove it got quieter over time.
- `explain <topic-or-port>` gives plain-English cards for services and
  ideas such as Telnet, SMB, AirPlay, Chromecast, Jupyter, Ollama,
  Minecraft, Docker, DNS, loopback, public Wi-Fi, and firewalls.
- `fix-guide <finding-or-port>` prints exact, ordered fix steps per
  operating system (macOS, Windows, Linux) for the common findings -
  Docker/Jupyter/Ollama exposure, Telnet, SMB, a firewall that is off,
  DNS surprises. It is read-only by design: DormShield prints the
  walkthrough and changes nothing; the student runs each step.

For judges and demos, three clearly labelled SAMPLE scenarios run
through the same findings pipeline as a real scan: a typical dorm
laptop, an IoT-heavy apartment, and a locked-down laptop. A clean
machine therefore does not make the product impossible to evaluate,
and sample data is never passed off as a live result.

## How we built it

DormShield is a new Python 3.10+ codebase created during the Cosmo
Hacks build window. It uses only the Python standard library: zero
dependencies, no installation step, and no sudo.

Listening services are read from `/proc/net` on Linux, parsed from
`lsof` on macOS, and parsed from `netstat -ano` on Windows. A labelled
loopback-probe fallback exists only when none of those evidence sources
is available, and the report says that it can understate exposure.
Findings combine bind-scope classification, a plain-English service
knowledge base, process-owner identification where the OS permits it,
gateway admin-port checks, DNS resolver classification, a second-signal
DNS comparison, and host-firewall evidence.

Reports are rendered as terminal text, self-contained HTML, and JSON
from the same findings. Saved JSON exports power verify, diff, and the
community summary. A standard-library zipapp build produces one
shareable `dormshield.pyz` file for students who do not want to clone a
repository.

## Challenges we ran into

- **Cross-platform evidence is uneven.** Linux exposes listening
  sockets cleanly through `/proc`; macOS and Windows require parsing
  `lsof` and `netstat`, including truncated program names, localized
  state words, malformed rows, and permission-limited output. The
  parsers are defensive, fixture-tested, and mutation-fuzzed (seeded
  fuzzing found and fixed invented-listener bugs), and a one-command
  field-test kit captures redacted real-machine output for regression
  fixtures on macOS and Windows. [Julian: update this after the
  MacBook field test; the Windows flow is prepared but not yet run on
  a real Windows machine.]
- **Honesty is a feature, not a footnote.** A silent gateway can mean
  restricted admin access or a wrong gateway guess. Differing DNS
  answers can mean a CDN, filtering, or hijacking. Inactive ufw or
  firewalld does not prove nftables is absent. DormShield states those
  limits inline instead of manufacturing certainty.
- **The ethical boundary had to be architectural.** DormShield never
  scans neighbours. The community feature therefore had to be built
  from voluntary self-audits, with patterns rather than rankings.
- **A secure machine makes a boring demo.** Labelled sample scenarios
  solve the presentation problem without faking a live scan.

## Accomplishments that we're proud of

- A working cross-platform self-audit with plain-English findings,
  concrete fixes, process names where available, and inline confidence
  notes.
- The audit -> fix -> verify loop, plus before/after diffs, so the
  tool proves a fix landed instead of only listing problems.
- A community summary that touches the "Community Life" half of the
  theme without scanning anyone else's device.
- Explain cards for every known service, reachable by topic, alias, or
  port number.
- A verified single-file zipapp build for easy sharing.
- Guided, operating-system-specific fix walkthroughs that keep
  DormShield read-only, plus a community snapshot diff over time.
- 132 automated tests covering parsers, malformed and fuzzed OS
  output, findings, DNS comparison, firewall evidence, saved-scan
  history, community merging and snapshot diffs, fix guides, reports,
  CLI behaviour, field-test redaction/replay, and the zipapp.
  [Re-check the count on the final submission build.]

## What we learned

- Bind scope is the beginner lesson that matters most: loopback versus
  all interfaces changes the meaning of the same service completely.
- Uncertainty should be visible in the product, not hidden in a README.
  "Unknown" and "best-effort" are more trustworthy than a confident
  guess.
- Consent can be a product mechanism. Voluntary exports make a
  community view possible without turning students into scanners of
  their neighbours.
- Plain English is technical work. Naming the program, the audience
  that can reach it, and the next action matters more than another
  severity label.

## What's next for DormShield

- Complete the real MacBook field test and patch parsers against the
  captured output; do the same for Windows when a machine is available.
- Recruit one or two real students to run DormShield on their own
  machines and share feedback and voluntary exports. [Julian: update
  only with real participants and permission.]
- Film the 2-3 minute demo around a live fix-and-verify moment, the
  labelled sample dorm scenario, and the community summary.
- Extend fix guides to every knowledge-base service.
- Explore a roommate/RA-friendly printable summary generated from the
  HTML report.

## Built with

- Python 3.10+ standard library
- `unittest`
- HTML and CSS generated by DormShield
- Git and GitHub
- AI coding assistance, disclosed below

## Try it out

- Public repository: https://github.com/rotomy/dormshield
  [Julian: update if the repository is transferred to ovu-lab.]
- Demo video: [Add the final 2-3 minute YouTube/Vimeo link.]
- Quick start: `python3 -m dormshield scan`
- Labelled sample: `python3 -m dormshield scan --demo`
- One-file build: `python3 scripts/build_zipapp.py`, then
  `python3 dist/dormshield.pyz scan`

## Theme fit: Tech for Student or Community Life

DormShield is built for the exact network conditions of student life:
shared dorm Wi-Fi, apartment routers, class-project servers, local AI
tools, game servers, casting receivers, and roommates who need to fix
shared exposure together. It teaches the one machine a student
controls, refuses to scan neighbours, explains security in accessible
language, and turns voluntary self-audits into a community picture
with collective fixes. Student life is the setting; community life is
the mechanism.

## AI-use disclosure - draft for Julian's sign-off

DormShield was designed and directed by Julian for Cosmo Hacks. Its
code was written with AI assistance during the official build window
(December 19, 2026 - January 18, 2027), from Julian's product brief
and direction. Julian reviewed the result, runs it, and can explain
how it works. No code was carried over from any previous project; this
is a new codebase created for this hackathon.

[Julian: confirm the exact AI tools to name here, confirm the wording
is personally accurate, and sign off before submission. Do not submit
this disclosure unchanged if any sentence is not true.]

## Submission checklist (not part of the public page)

- [ ] Julian approves the project name, tagline, inspiration, and
      AI-use disclosure.
- [ ] Final repository link is public and contains the submission build.
- [ ] Demo video is 2-3 minutes, uploaded, and embeddable.
- [ ] Devpost registration and College+ division are correct.
- [ ] Exact final test count and field-test status are updated.
- [ ] No real-student claim appears without a real participant and
      permission.
- [ ] Submission is completed before January 18, 2027, 4:00 PM CST.
