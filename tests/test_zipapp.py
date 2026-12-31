"""Single-file zipapp build tests.

The archive is built into a temporary directory and run as a real
subprocess, exactly as a student who received the file would run it.
Only the labelled demo path is exercised, so no network is touched.
"""

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_SCRIPT = os.path.join(REPO_ROOT, "scripts", "build_zipapp.py")


def load_builder():
    spec = importlib.util.spec_from_file_location(
        "build_zipapp", BUILD_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestZipapp(unittest.TestCase):
    def test_builds_runnable_single_file(self):
        builder = load_builder()
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "dist", "dormshield.pyz")
            built = builder.build_zipapp(output)
            self.assertTrue(os.path.isfile(built))

            with zipfile.ZipFile(built) as archive:
                names = archive.namelist()
            self.assertIn("__main__.py", names)
            self.assertIn("dormshield/cli.py", names)
            self.assertIn("dormshield/checks.py", names)
            self.assertTrue(all(
                name.endswith(".py") or name.endswith("/")
                for name in names))
            self.assertFalse(any("__pycache__" in name for name in names))
            self.assertFalse(any(name.startswith("tests/") for name in names))

            proc = subprocess.run(
                [sys.executable, str(built), "scan", "--demo", "--json"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["tool"], "dormshield")
            self.assertTrue(data["sample_data"])
            self.assertEqual(data["firewall"]["state"], "on")

            explain = subprocess.run(
                [sys.executable, str(built), "explain", "2375"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(explain.returncode, 0, explain.stderr)
            self.assertIn("Docker API", explain.stdout)

    def test_rebuild_from_same_source_is_byte_identical(self):
        builder = load_builder()
        with tempfile.TemporaryDirectory() as tmp:
            digests = []
            for name in ("one.pyz", "two.pyz"):
                output = builder.build_zipapp(os.path.join(tmp, name))
                with open(output, "rb") as fh:
                    digests.append(hashlib.sha256(fh.read()).hexdigest())
            self.assertEqual(digests[0], digests[1])


if __name__ == "__main__":
    unittest.main()
