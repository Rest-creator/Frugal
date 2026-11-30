"""Unit tests for unified ./frugal CLI."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "frugal_cli.py"


class TestFrugalCLI(unittest.TestCase):
    def test_help_lists_all_core_subcommands(self):
        proc = subprocess.run([sys.executable, str(CLI), "--help"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        for cmd in ("status", "providers", "scan", "report", "fix", "cycle", "approve", "deploy", "rollback", "promote-test"):
            self.assertIn(cmd, proc.stdout)

    def test_zero_arg_renders_daytona_home_screen(self):
        proc = subprocess.run([sys.executable, str(CLI)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Frugal", proc.stdout)
        self.assertIn("Self-learning defensive security", proc.stdout)
        self.assertIn("Get started", proc.stdout)
        self.assertIn("> frugal status", proc.stdout)

    def test_providers_and_status_commands_succeed(self):
        prov = subprocess.run([sys.executable, str(CLI), "providers"], capture_output=True, text=True)
        self.assertIn("IGM Providers", prov.stdout)
        self.assertIn("claude", prov.stdout)
        self.assertIn("codex", prov.stdout)
        self.assertIn("agy", prov.stdout)

        st = subprocess.run([sys.executable, str(CLI), "status"], capture_output=True, text=True)
        self.assertEqual(st.returncode, 0)
        self.assertIn("Defense Status", st.stdout)
        self.assertIn("Coverage", st.stdout)

    def test_fix_missing_finding_fails_cleanly(self):
        proc = subprocess.run(
            [sys.executable, str(CLI), "fix", "FINDING-DOES-NOT-EXIST"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("finding not found", proc.stderr)


if __name__ == "__main__":
    unittest.main()
