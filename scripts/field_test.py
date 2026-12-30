#!/usr/bin/env python3
"""One-command DormShield field test for Julian's MacBook.

Run from the repo root:

    python3 scripts/field_test.py

Writes dormshield-field-test.txt in the current directory: real lsof
output, routing/DNS facts, and a full DormShield scan, with usernames,
home path, hostname, and MAC addresses redacted. Paste the whole file
back so the parsers can be patched against reality and the capture can
become a regression fixture.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dormshield.field_test import main

if __name__ == "__main__":
    raise SystemExit(main())
