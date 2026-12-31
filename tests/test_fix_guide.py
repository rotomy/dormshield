"""Fix-guide tests: coverage per OS, lookup, read-only rendering.

Smart R2 decision 6. The guides are content, so the tests pin the
content contract: every required finding has exact steps for macOS,
Windows, and Linux; lookup works by topic, alias, and port number;
rendering states the read-only boundary and never claims DormShield
will change anything itself.
"""

import unittest

from dormshield.cli import main
from dormshield.fix_guide import (
    FIX_GUIDES,
    OS_NAMES,
    lookup_fix_guide,
    render_fix_guide,
)

REQUIRED = ("docker", "jupyter", "ollama", "telnet", "smb",
            "firewall", "dns")

# A distinctive exact step/command per guide per OS, so a guide that
# loses its OS-specific content fails loudly instead of going vague.
EXPECTED_STEPS = {
    "docker": {"macos": "Docker Desktop", "windows": "DOCKER_HOST",
               "linux": "/etc/docker/daemon.json"},
    "jupyter": {"macos": "--ip=127.0.0.1", "windows": "PowerShell",
                "linux": "jupyter_server_config.py"},
    "ollama": {"macos": "launchctl unsetenv OLLAMA_HOST",
               "windows": "Environment Variables",
               "linux": "systemctl edit ollama"},
    "telnet": {"macos": "Remote Login", "windows": "services.msc",
               "linux": "systemctl disable --now"},
    "smb": {"macos": "File Sharing", "windows": "Public",
            "linux": "smbd"},
    "firewall": {"macos": "socketfilterfw",
                 "windows": "Set-NetFirewallProfile",
                 "linux": "ufw enable"},
    "dns": {"macos": "1.1.1.1", "windows": "DNS server assignment",
            "linux": "nmcli"},
}


class TestFixGuideCoverage(unittest.TestCase):
    def test_required_guides_exist_with_all_os_steps(self):
        for key in REQUIRED:
            self.assertIn(key, FIX_GUIDES)
            guide = FIX_GUIDES[key]
            self.assertEqual(set(guide.steps), set(OS_NAMES), key)
            for os_name in OS_NAMES:
                self.assertGreaterEqual(len(guide.steps[os_name]), 3,
                                        (key, os_name))
                joined = " ".join(guide.steps[os_name])
                self.assertIn(EXPECTED_STEPS[key][os_name], joined,
                              (key, os_name))

    def test_every_guide_renders_all_os_and_read_only_boundary(self):
        for key, guide in FIX_GUIDES.items():
            text = render_fix_guide(guide)
            for heading in ("== macOS ==", "== Windows ==", "== Linux =="):
                self.assertIn(heading, text, key)
            self.assertIn("DormShield changes nothing", text, key)
            self.assertIn("Verify:", text, key)
            self.assertIn("verify before.json", text, key)
            for line in text.splitlines():
                self.assertLessEqual(len(line), 80, (key, line))

    def test_single_os_rendering(self):
        text = render_fix_guide(FIX_GUIDES["smb"], os_name="windows")
        self.assertIn("== Windows ==", text)
        self.assertNotIn("== macOS ==", text)
        self.assertNotIn("== Linux ==", text)
        with self.assertRaises(ValueError):
            render_fix_guide(FIX_GUIDES["smb"], os_name="plan9")


class TestFixGuideLookup(unittest.TestCase):
    def test_topic_alias_and_port_lookup(self):
        cases = {
            "docker": "docker", "Docker API": "docker", "2375": "docker",
            "jupyter": "jupyter", "notebook": "jupyter", "8888": "jupyter",
            "ollama": "ollama", "local-ai": "ollama", "11434": "ollama",
            "telnet": "telnet", "23": "telnet",
            "smb": "smb", "file sharing": "smb", "445": "smb",
            "139": "smb",
            "firewall": "firewall", "firewall-off": "firewall",
            "dns": "dns", "resolver": "dns", "53": "dns",
        }
        for name, key in cases.items():
            guide = lookup_fix_guide(name)
            self.assertIsNotNone(guide, name)
            self.assertEqual(guide.key, key, name)

    def test_unknown_returns_none(self):
        self.assertIsNone(lookup_fix_guide("warp-drive"))
        self.assertIsNone(lookup_fix_guide("9999"))


class TestFixGuideCli(unittest.TestCase):
    def test_cli_known_and_unknown(self):
        import contextlib
        import io

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = main(["fix-guide", "telnet", "--os", "linux"])
        self.assertEqual(code, 0)
        self.assertIn("== Linux ==", out.getvalue())
        self.assertIn("changes nothing", out.getvalue())

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = main(["fix-guide", "warp-drive"])
        self.assertEqual(code, 2)
        self.assertIn("Available fix guides:", err.getvalue())
        self.assertIn("docker", err.getvalue())


if __name__ == "__main__":
    unittest.main()
