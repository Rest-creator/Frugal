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
    def test_registry_contains_native_and_docker_tools(self):
        native_ids = [t.id for t in registry.list_tools(include_docker=False)]
        self.assertEqual(native_ids, ["auth-log-analyzer", "secret-scanner", "sast-rules", "web-headers-tls"])
        all_ids = [t.id for t in registry.list_tools(include_docker=True)]
        self.assertEqual(
            all_ids,
            [
                "auth-log-analyzer",
                "secret-scanner",
                "sast-rules",
                "web-headers-tls",
                "gitleaks",
                "trivy",
                "semgrep",
                "nuclei",
                "katana",
                "ffuf",
                "testssl",
                "naabu",
                "zap",
                "grype",
                "checkov",
                "hadolint",
                "trufflehog",
            ],
        )
        for t in registry.list_tools():
            exe, _kind = t.resolve_executable(ROOT)
            self.assertTrue(exe.exists(), f"Missing executable for {t.id}: {exe}")

    def test_auth_log_analyzer_routes_ssh_log_and_hbec_jsonl(self):
        tool = registry.get_tool("auth-log-analyzer")
        self.assertIsNotNone(tool)
        ssh_fixture = ROOT / "prober" / "fixtures" / "distributed_bruteforce.log"
        hbec_fixture = ROOT / "prober" / "fixtures" / "hbec_distributed_stuffing.jsonl"

        ssh_exe, _ = tool.resolve_executable_for_target(str(ssh_fixture), ROOT)
        hbec_exe, _ = tool.resolve_executable_for_target(str(hbec_fixture), ROOT)
        self.assertIn("baseline-ssh-detector", str(ssh_exe))
        self.assertIn("hbec-auth-detector", str(hbec_exe))

        proc = subprocess.run(
            [
                sys.executable,
                str(CLI),
                "scan",
                "--target",
                str(ssh_fixture),
                "--tools",
                "auth-log-analyzer",
                "--no-auto-igm",
                "--no-emit",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        alerts = data["tools_run"][0]["target_alerts"]
        self.assertGreaterEqual(len(alerts), 1, "auth-log-analyzer must alert on SSH distributed brute-force log")

    def test_docker_tool_parsers(self):
        import importlib.util

        def _load(rel_path: str, name: str):
            spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        gl = _load("tools/gitleaks/scan.py", "gl_scan")
        gl_hits = gl.parse_gitleaks_json(
            'banner\n[{"RuleID":"jwt","File":"/target/a.env","StartLine":3,"Secret":"eyJhbGciOiJIUzI1NiJ9"}]',
            Path("/repo"),
        )
        self.assertEqual(len(gl_hits), 1)
        self.assertEqual(gl_hits[0]["rule"], "jwt")
        self.assertEqual(gl_hits[0]["file"], "/repo/a.env")

        tv = _load("tools/trivy/scan.py", "tv_scan")
        tv_hits = tv.parse_trivy_json(
            json.dumps({
                "Results": [{
                    "Target": "requirements.txt",
                    "Vulnerabilities": [{"Severity": "HIGH", "VulnerabilityID": "CVE-2026-0001", "PkgName": "urllib3", "InstalledVersion": "1.0", "FixedVersion": "2.0"}],
                    "Secrets": [{"Severity": "CRITICAL", "RuleID": "aws-access-key-id", "StartLine": 2, "Title": "AWS Key"}],
                }]
            }),
            Path("/repo"),
        )
        self.assertEqual(len(tv_hits), 2)
        self.assertEqual({h["kind"] for h in tv_hits}, {"vuln", "secret"})

        sg = _load("tools/semgrep/scan.py", "sg_scan")
        sg_hits = sg.parse_semgrep_json(
            json.dumps({
                "results": [{
                    "check_id": "python.lang.security.audit.subprocess-shell-true",
                    "path": "/target/app.py",
                    "start": {"line": 12},
                    "extra": {"severity": "ERROR", "message": "Avoid shell=True"},
                }]
            }),
            Path("/repo"),
        )
        self.assertEqual(len(sg_hits), 1)
        self.assertEqual(sg_hits[0]["file"], "/repo/app.py")

        nc = _load("tools/nuclei/scan.py", "nc_scan")
        nc_hits = nc.parse_nuclei_jsonl(
            json.dumps({"template-id": "http-missing-security-headers", "info": {"severity": "info", "name": "Missing HSTS"}, "matched-at": "https://example.com"})
        )
        self.assertEqual(len(nc_hits), 1)
        self.assertEqual(nc_hits[0]["template_id"], "http-missing-security-headers")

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
