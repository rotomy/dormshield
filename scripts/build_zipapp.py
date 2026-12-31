#!/usr/bin/env python3
"""Build DormShield as one shareable Python zipapp.

Run from anywhere:

    python3 scripts/build_zipapp.py

Produces dist/dormshield.pyz in the repo. The recipient needs only
Python 3.10+:

    python3 dormshield.pyz scan

The build verifies itself before reporting success: it runs the new
archive's labelled demo scan and checks the JSON really came from
DormShield. Only the dormshield package's .py files are packed - no
tests, docs, caches, or local scan exports.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipapp
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = REPO_ROOT / "dormshield"
DEFAULT_OUTPUT = REPO_ROOT / "dist" / "dormshield.pyz"
# Fixed timestamps make rebuilds from the same source byte-identical.
FIXED_MTIME = 315619200  # 1980-01-02 UTC; zip stores local time, so
# 1980-01-01 UTC reads as 1979 in western timezones and zipfile rejects it
ROOT_MAIN = '''"""Entry point for the single-file DormShield zipapp."""

from dormshield.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
'''


def _stage_package(staging):
    """Copy only DormShield's Python modules into the staging tree."""
    package = staging / "dormshield"
    package.mkdir()
    copied = []
    for source in sorted(PACKAGE_DIR.glob("*.py")):
        target = package / source.name
        shutil.copyfile(source, target)
        copied.append(target)
    root_main = staging / "__main__.py"
    root_main.write_text(ROOT_MAIN, encoding="utf-8")
    copied.append(root_main)
    for path in copied:
        os.utime(path, (FIXED_MTIME, FIXED_MTIME))
    # Directory entries are packed too; fix their timestamps as well
    # so rebuilds from the same source stay byte-identical.
    os.utime(package, (FIXED_MTIME, FIXED_MTIME))
    os.utime(staging, (FIXED_MTIME, FIXED_MTIME))
    return copied


def verify_zipapp(path):
    """Run the archive's demo scan; raise RuntimeError if it misbehaves."""
    proc = subprocess.run(
        [sys.executable, str(path), "scan", "--demo", "--json"],
        capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(
            "zipapp verification failed (exit {}): {}".format(
                proc.returncode, proc.stderr.strip() or proc.stdout.strip()))
    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(
            "zipapp verification returned invalid JSON: {}".format(exc))
    if data.get("tool") != "dormshield" or data.get("sample_data") is not True:
        raise RuntimeError(
            "zipapp verification returned unexpected JSON: {!r}".format(
                {key: data.get(key) for key in ("tool", "sample_data")}))
    return data


def build_zipapp(output=DEFAULT_OUTPUT):
    """Build and verify the zipapp; return the output Path."""
    output = Path(output)
    if not output.is_absolute():
        output = (Path.cwd() / output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dormshield-zipapp-") as tmp:
        staging = Path(tmp)
        _stage_package(staging)
        # zipapp writes the shebang and packs the staged tree. The
        # archive is still just Python: no dependencies ride along.
        zipapp.create_archive(
            staging,
            target=output,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )
    verify_zipapp(output)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Build dist/dormshield.pyz, a single-file "
                    "DormShield that needs only Python 3.10+.")
    parser.add_argument(
        "--output", default=str(DEFAULT_OUTPUT),
        help="where to write the zipapp (default: dist/dormshield.pyz)")
    args = parser.parse_args(argv)
    try:
        output = build_zipapp(args.output)
    except (OSError, RuntimeError) as exc:
        print("Could not build zipapp: {}".format(exc), file=sys.stderr)
        return 1
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print("Built and verified {}".format(output))
    print("Size: {} bytes".format(output.stat().st_size))
    print("SHA-256: {}".format(digest))
    print("Share that one file; run it with: python3 dormshield.pyz scan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
