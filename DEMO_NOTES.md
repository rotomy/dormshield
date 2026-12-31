# DormShield demo video notes (2-3 minutes)

Goal: a judge who has never thought about dorm-network exposure finishes
the video understanding one idea - *who can reach the services on my
computer?* - and believing a beginner could act on it.

Setup before recording: terminal with a large font, repo cloned, a browser
tab ready for the HTML report. FIRST, on the actual MacBook: run
`python3 scripts/field_test.py`, paste the capture back for parser
fixes, and only film after a real scan on the Mac behaves (Smart R1's
top decision - the demo machine is the biggest technical risk).
Optional but powerful: start a throwaway dev server bound to all
interfaces (`python3 -m http.server 8080`) so the live scan has one real
finding to fix on camera. Save the before state:
`python3 -m dormshield scan --save before.json`. Also build the shareable
zipapp before recording (`python3 scripts/build_zipapp.py`) so the close
can show one file a roommate can run with only Python installed.

## Flow

**0:00-0:20 - Hook.**
"Your dorm network has 200 strangers on it. Your laptop is offering some of
them services right now - do you know which ones?" Show a plain desktop /
terminal. State the boundary in one sentence: "DormShield never scans other
people. It audits your own machine, your router, and your DNS - the things
you can actually fix."

**0:20-0:50 - Live scan.**
Run `python3 -m dormshield scan`. Walk the posture line first ("Needs
attention" or "Looking quiet" - words, not a fake security score), then
the honest counts and confidence notes. Point at the firewall finding:
on, partly on, off, or honestly unknown, with the evidence named. If
the throwaway dev server is running, land on it: "Port 8080, reachable
from the whole network. I started this for a class project and forgot
it." Explain bind scope in one breath: loopback = only me, all
interfaces = the whole floor.

**0:50-1:40 - Demo scenario walkthrough.**
"A clean machine makes a boring demo, so here's the sample dorm laptop:"
`python3 -m dormshield scan --demo`. Point at the SAMPLE DATA banner (say
out loud that it's labelled - judges reward honesty). Walk the two FIX
findings: Telnet ("your password as plain text") and SMB file sharing
("WannaCry spread through this") - point at the program names ("the
program holding this door is 'smbd'"). Then the UDP pair: SSDP/UPnP
announcing the laptop to the floor (CHECK) next to mDNS labelled normal
(INFO) - "not everything open is an emergency; DormShield tells you
which is which". Then the OK database bound to loopback ("same kind of
service, bound the safe way - that's the whole lesson") and the OK
firewall finding ("a second line of defence, reported from the OS
itself"). If time allows, cut briefly to `--demo iot`: AirPlay and
Chromecast are now named student-life services rather than unknown
ports, and that sample's firewall is off - the contrast makes the
posture line land.

**1:40-2:05 - Apply one fix, verify it.**
Stop the dev server (Ctrl-C) or restart it bound to loopback
(`python3 -m http.server 8080 --bind 127.0.0.1`). Then
`python3 -m dormshield verify before.json` - the flagged dev server
reads FIXED on camera. "One flag. That's the fix DormShield suggested,
and verify proves it landed - audit, fix, confirm." If time allows,
`scan --diff before.json` shows the counts moving. For a scarier
finding, `python3 -m dormshield fix-guide telnet` (or `fix-guide
2375`) shows the exact per-OS steps - say out loud that DormShield
prints them and changes nothing itself; the student stays in control.

**2:05-2:25 - Community + HTML report + explain.**
`python3 -m dormshield community --demo` - "roommates each audit their
own machine and share the export; nobody scans anybody, but the floor
gets one shared picture and fixes worth doing together. That's the
community half of student life." Land on one shared pattern and the
collective firewall fix if it is visible. If seconds allow,
`community --demo-diff` is the sequel: same sample students a week
later, "7 fixes -> 2 fixes", patterns resolved group-wide. Then the HTML report and
explain: `python3 -m dormshield scan --demo --html report.html`, open
it in the browser: same findings, shareable with a roommate or RA.
Then `python3 -m dormshield explain 2375` (or `explain jupyter` /
`explain ollama` if those fit the narration better) - "every scary
word in the report has a plain-English card, including the student
tools people actually run, and you can look it up by port number."

**2:25-2:45 - Close.**
Recap the boundary and the lesson: "You can't control the 200 strangers.
You can control what your computer offers them." Mention: Python standard
library only, zero dependencies, no sudo, 132 tests, MIT license,
Linux/macOS/Windows listener and firewall reading (say honestly whether
the Mac field test has happened by filming day), and the one-file
zipapp a roommate can run. End on the repo URL.

## Recording tips

- Keep the terminal at 80-100 columns; the report is designed for it.
- Read findings aloud in your own words - do not just scroll.
- If the live scan is totally clean, that's fine: say so, and let the demo
  scenario carry the findings. Never fake a live result.
- Total target: about 2:45. Cut the explain segment first if over time.
