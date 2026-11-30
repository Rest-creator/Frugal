"""Unit tests for First-Wave Security Tools & Interactive Scan Flow."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "prober"))

import registry  # noqa: E402
import run_probes  # noqa: E402

CLI = ROOT / "frugal_cli.py"


class TestFirstWaveTools(unittest.TestCase):
    def test_registry_contains_all_four_first_wave_tools(self):
        ids = [t.id for t in registry.list_tools()]
        self.assertEqual(ids, ["auth-log-analyzer", "secret-scanner", "sast-rules", "web-headers-tls"])
        for t in registry.list_tools():
            exe, _kind = t.resolve_executable(ROOT)
            self.assertTrue(exe.exists(), f"Missing executable for {t.id}: {exe}")

    def test_secret_scanner_probes_baseline_loophole_and_benign(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            scan = run_probes.run_all_probes(
                results_dir=t / "results",
                candidates_dir=t / "candidates",
                override_target=ROOT / "tools" / "secret-scanner" / "scan.py",
                target_tool_filter="tools/secret-scanner/scan.py",
                emit_findings=False,
            )
            by_id = {r["probe_id"]: r["status"] for r in scan["results"]}
            self.assertEqual(by_id["PROBE-SEC-001-aws-key"], "PASS (TP)")
            self.assertEqual(by_id["PROBE-SEC-002-github-stripe-tokens"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-SEC-003-benign-placeholders"], "PASS (TN)")

    def test_sast_rules_probes_baseline_loophole_and_benign(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            scan = run_probes.run_all_probes(
                results_dir=t / "results",
                candidates_dir=t / "candidates",
                override_target=ROOT / "tools" / "sast-rules" / "scan.py",
                target_tool_filter="tools/sast-rules/scan.py",
                emit_findings=False,
            )
            by_id = {r["probe_id"]: r["status"] for r in scan["results"]}
            self.assertEqual(by_id["PROBE-SAST-001-subprocess-shell-true"], "PASS (TP)")
            self.assertEqual(by_id["PROBE-SAST-002-unsafe-deserialization"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-SAST-003-benign-safe-python"], "PASS (TN)")

    def test_web_headers_probes_baseline_loophole_and_benign(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            scan = run_probes.run_all_probes(
                results_dir=t / "results",
                candidates_dir=t / "candidates",
                override_target=ROOT / "tools" / "web-headers-tls" / "scan.py",
                target_tool_filter="tools/web-headers-tls/scan.py",
                emit_findings=False,
            )
            by_id = {r["probe_id"]: r["status"] for r in scan["results"]}
            self.assertEqual(by_id["PROBE-WEB-001-missing-hsts"], "PASS (TP)")
            self.assertEqual(by_id["PROBE-WEB-002-cors-wildcard-credentials"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-WEB-003-benign-hardened-headers"], "PASS (TN)")

    def test_cli_scan_runs_selected_tools_and_emits_structured_json(self):
        proc = subprocess.run(
            [
                sys.executable,
                str(CLI),
                "scan",
                "--tools",
                "secret-scanner,sast-rules,web-headers-tls",
                "--no-auto-igm",
                "--no-emit",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual([t["tool_id"] for t in data["tools_run"]], ["secret-scanner", "sast-rules", "web-headers-tls"])
        for entry in data["tools_run"]:
            self.assertGreaterEqual(len(entry["self_audit_loopholes"]), 1)


if __name__ == "__main__":
    unittest.main()
