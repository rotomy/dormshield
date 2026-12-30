# DormShield demo video notes (2-3 minutes)

Goal: a judge who has never thought about dorm-network exposure finishes
the video understanding one idea - *who can reach the services on my
computer?* - and believing a beginner could act on it.

Setup before recording: terminal with a large font, repo cloned, a browser
tab ready for the HTML report. Optional but powerful: start a throwaway dev
server bound to all interfaces (`python3 -m http.server 8080`) so the live
scan has one real finding to fix on camera.

## Flow

**0:00-0:20 - Hook.**
"Your dorm network has 200 strangers on it. Your laptop is offering some of
them services right now - do you know which ones?" Show a plain desktop /
terminal. State the boundary in one sentence: "DormShield never scans other
people. It audits your own machine, your router, and your DNS - the things
you can actually fix."

**0:20-0:50 - Live scan.**
Run `python3 -m dormshield scan`. Walk the summary line first ("honest
counts, no fake security score"), then one finding. If the throwaway dev
server is running, land on it: "Port 8080, reachable from the whole
network. I started this for a class project and forgot it." Explain bind
scope in one breath: loopback = only me, all interfaces = the whole floor.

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
service, bound the safe way - that's the whole lesson").

**1:40-2:05 - Apply one fix, re-scan.**
Stop the dev server (Ctrl-C) or restart it bound to loopback
(`python3 -m http.server 8080 --bind 127.0.0.1`). Re-run the live scan.
The finding flips from CHECK to OK. "One flag. That's the fix DormShield
suggested, and now only my computer can reach it."

**2:05-2:25 - HTML report + explain.**
`python3 -m dormshield scan --demo --html report.html`, open it in the
browser: same findings, shareable with a roommate or RA. Then
`python3 -m dormshield explain 5353` - "every scary word in the report
has a plain-English card, and you can look it up by the port number
right from the finding."

**2:25-2:45 - Close.**
Recap the boundary and the lesson: "You can't control the 200 strangers.
You can control what your computer offers them." Mention: Python standard
library only, zero dependencies, no sudo, 58 tests, MIT license,
Linux/macOS/Windows listener reading (lsof/netstat parsers
fixture-tested; first real Mac run is the field test - say so). End on the
repo URL.

## Recording tips

- Keep the terminal at 80-100 columns; the report is designed for it.
- Read findings aloud in your own words - do not just scroll.
- If the live scan is totally clean, that's fine: say so, and let the demo
  scenario carry the findings. Never fake a live result.
- Total target: about 2:45. Cut the explain segment first if over time.
