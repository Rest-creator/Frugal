"""End-to-end CLI tests for `frugal target` and `frugal incidents`."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "frugal_cli.py"
sys.path.insert(0, str(ROOT / "reporter"))

import incident_ledger  # noqa: E402


class TestCLITargetAndIncidents(unittest.TestCase):
    def test_target_lifecycle_show_set_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope_file = Path(tmp) / "scope.json"

            # 1. Fail-closed before configuration
            ver_before = subprocess.run(
                [sys.executable, str(CLI), "target", "verify", "victim", "--scope-file", str(scope_file)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ver_before.returncode, 1)
            self.assertIn("BLOCKED", ver_before.stdout)

            # 2. Configure scope
            set_proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "target",
                    "set",
                    "--allow-host",
                    "victim",
                    "--allow-cidr",
                    "10.211.55.0/24",
                    "--allow-url",
                    "http://10.211.55.10:8080",
                    "--max-rps",
                    "3.5",
                    "--max-concurrency",
                    "3",
                    "--scope-file",
                    str(scope_file),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(set_proc.returncode, 0, set_proc.stderr)
            self.assertTrue(scope_file.exists())

            # 3. Additive host update preserves prior allowlist
            add_proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "target",
                    "set",
                    "--add-host",
                    "app.local",
                    "--scope-file",
                    str(scope_file),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(add_proc.returncode, 0, add_proc.stderr)

            show_json = subprocess.run(
                [sys.executable, str(CLI), "target", "show", "--json", "--scope-file", str(scope_file)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(show_json.returncode, 0)
            data = json.loads(show_json.stdout)
            self.assertEqual(data["allowlisted_hosts"], ["victim", "app.local"])
            self.assertEqual(data["max_rps"], 3.5)

            # 4. Verify allowed, out-of-scope, and blocked metadata IP
            ok_proc = subprocess.run(
                [sys.executable, str(CLI), "target", "verify", "10.211.55.10", "--scope-file", str(scope_file)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_proc.returncode, 0)
            self.assertIn("ALLOWED", ok_proc.stdout)

            meta_proc = subprocess.run(
                [sys.executable, str(CLI), "target", "verify", "169.254.169.254", "--scope-file", str(scope_file)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(meta_proc.returncode, 1)
            self.assertIn("BLOCKED", meta_proc.stdout)

    def test_incidents_cli_filter_json_and_export_md(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ledger = t / "incidents.jsonl"
            md_out = t / "incidents.md"

            incident_ledger.record_incidents(
                "http://10.211.55.10:8080",
                [
                    {
                        "vuln_class": "cors_wildcard",
                        "title": "Permissive CORS",
                        "severity": "high",
                        "location": "/api",
                        "tool_id": "web-headers-tls",
                    },
                    {
                        "vuln_class": "info_banner",
                        "title": "Server version banner",
                        "severity": "info",
                        "location": "/",
                        "tool_id": "nuclei",
                    },
                ],
                ledger_path=ledger,
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "incidents",
                    "--status",
                    "open",
                    "--severity",
                    "high",
                    "--json",
                    "--export-md",
                    "--ledger",
                    str(ledger),
                    "--md-out",
                    str(md_out),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = json.loads(proc.stdout)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["vuln_class"], "cors_wildcard")
            self.assertTrue(md_out.exists())
            self.assertIn("Permissive CORS", md_out.read_text())

    def test_target_set_json_flag_and_api_json_contract_guardrail(self):
        import importlib
        from unittest.mock import patch

        from api import scout as api_scout

        cli_main = importlib.import_module("cli.main")

        with tempfile.TemporaryDirectory() as tmp:
            scope_file = Path(tmp) / "scope.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "target",
                    "set",
                    "--allow-host",
                    "student.hbca.tech",
                    "--scope-file",
                    str(scope_file),
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIn("student.hbca.tech", payload["allowlisted_hosts"])

        # api_scout.verify_target must tolerate exit code 1 (blocked) and return JSON
        with patch.object(api_scout, "_call", return_value={"target": "evil.example", "allowed": False}) as mock_call:
            res = api_scout.verify_target("evil.example")
            self.assertFalse(res["allowed"])
            mock_call.assert_called_once_with(["target", "verify", "evil.example"], tolerate_nonzero=True)

        # Guardrail: every CLI subcommand invoked by api/ with json_output=True must accept --json
        parser = cli_main.build_parser()
        json_cli_invocations = [
            ["target", "show", "--json"],
            ["target", "set", "--allow-host", "example.com", "--json"],
            ["target", "verify", "example.com", "--json"],
            ["arsenal", "list", "--json"],
            ["arsenal", "show", "web-baseline-headers", "--json"],
            ["incidents", "--json"],
            ["scan", "https://example.com", "--json"],
            ["verify", "INC-001", "--json"],
            ["verify", "--all", "--json"],
            ["report", "example.com", "--json"],
            ["probe", "once", "--json"],
            ["probe", "status", "--json"],
            ["upgrades", "--json"],
            ["igm", "eval", "--json"],
        ]
        for argv in json_cli_invocations:
            ns = parser.parse_args(argv)
            self.assertTrue(getattr(ns, "json", False), f"{argv} did not set args.json=True")


if __name__ == "__main__":
    unittest.main()
