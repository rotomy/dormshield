#!/usr/bin/env python3
"""One-command DormShield field test for a real Mac or Windows machine.

Run from the repo root:

    macOS:   python3 scripts/field_test.py
    Windows: py -3 scripts\field_test.py   (in PowerShell or cmd;
             'python scripts\field_test.py' also works)

Writes dormshield-field-test.txt in the current directory: the real
OS output DormShield parses (lsof on macOS; netstat, firewall profile
states, and DNS servers on Windows), routing/DNS facts, and a full
DormShield scan, with usernames, home path, hostname, and MAC
addresses redacted. Paste the whole file back so the parsers can be
patched against reality and the capture can become a regression
fixture. No administrator rights needed; every command is read-only.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dormshield.field_test import main

if __name__ == "__main__":
    raise SystemExit(main())
