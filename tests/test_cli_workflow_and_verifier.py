"""Unit tests for Frugal's true-positive verifier, secret redaction, deduplication, and action-first CLI."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import scope  # noqa: E402
from cli import main as cli_entry  # noqa: E402
from prober import verifier  # noqa: E402
from prober.verifier import HttpResponse  # noqa: E402
from reporter import incident_ledger, security_report  # noqa: E402


SPA_HTML = (
    "<!doctype html><html lang='en'><head><meta charset='UTF-8'>"
    "<title>Demo SPA</title></head><body><div id='root'></div>"
    "<script type='module' src='/assets/index.js'></script></body></html>"
)


class TestVerifierAndRedaction(unittest.TestCase):
    def _policy(self, host: str = "demo.example") -> dict:
        return {
            "allowlisted_hosts": [host],
            "allowlisted_cidrs": [],
            "allowlisted_urls": [f"https://{host}"],
            "blocked_cidrs": list(scope.DEFAULT_BLOCKED_CIDRS),
            "max_rps": 5.0,
            "max_concurrency": 2,
            "max_duration_s": 60,
        }

    def test_spa_soft404_downgrades_sensitive_paths_and_deduplicates_headers(self):
        def fake_fetch(url: str, method: str = "GET", headers=None, timeout_s: float = 10.0) -> HttpResponse:
            return HttpResponse(
                url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                content_type="text/html",
                body=SPA_HTML,
                latency_ms=42,
            )

        res = verifier.run_verified_url_scan(
            "https://demo.example",
            scope_policy=self._policy(),
            fetcher=fake_fetch,
        )
        self.assertTrue(res["ok"])
        fp_paths = {fp["path"]: fp["reason"] for fp in res["false_positives"]}
        for sp in ("/.env", "/.git/HEAD", "/swagger.json", "/admin"):
            self.assertIn(sp, fp_paths)
            self.assertIn("soft-404", fp_paths[sp])

        # No sensitive path confirmed
        confirmed_rules = {f["vuln_class"]: f for f in res["confirmed"]}
        for bad_rule in ("exposed_env", "exposed_git_head", "exposed_swagger", "exposed_admin"):
            self.assertNotIn(bad_rule, confirmed_rules)

        # missing_hsts collapsed into ONE finding with all 4 routes
        self.assertIn("missing_hsts", confirmed_rules)
        self.assertEqual(
            confirmed_rules["missing_hsts"]["affected_paths"],
            ["/", "/robots.txt", "/health", "/api"],
        )

    def test_true_positive_sensitive_paths_confirmed_and_secrets_redacted(self):
        raw_secret = "SUPER_SECRET_DB_PASSWORD_987654321"
        raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

        def fake_fetch(url: str, method: str = "GET", headers=None, timeout_s: float = 10.0) -> HttpResponse:
            if "frugal-check" in url:
                return HttpResponse(url, 404, {"content-type": "text/plain"}, "text/plain", "Not Found", 15)
            if url.endswith("/.env"):
                body = f"DATABASE_URL=postgres://user:{raw_secret}@db:5432/app\nJWT_TOKEN={raw_jwt}\n"
                return HttpResponse(url, 200, {"content-type": "text/plain"}, "text/plain", body, 20)
            if url.endswith("/.git/HEAD"):
                return HttpResponse(url, 200, {"content-type": "text/plain"}, "text/plain", "ref: refs/heads/main\n", 18)
            if url.endswith("/swagger.json"):
                body = json.dumps({"openapi": "3.0.3", "info": {"title": "Demo API"}, "paths": {"/users": {}}})
                return HttpResponse(url, 200, {"content-type": "application/json"}, "application/json", body, 22)
            if url.endswith("/admin"):
                return HttpResponse(url, 200, {"content-type": "text/html"}, "text/html", "<html><h1>Admin Dashboard Login</h1></html>", 25)
            return HttpResponse(
                url,
                200,
                {
                    "content-type": "text/html",
                    "strict-transport-security": "max-age=31536000",
                    "x-content-type-options": "nosniff",
                    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                    "x-frame-options": "DENY",
                },
                "text/html",
                "<html><body>Home</body></html>",
                12,
            )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ledger = t / "incidents.jsonl"
            rep_dir = t / "reports"
            scope_file = t / "scope.json"
            scope_file.write_text(json.dumps(self._policy()))

            res = verifier.run_verified_url_scan(
                "https://demo.example",
                scope_path=scope_file,
                fetcher=fake_fetch,
            )
            self.assertTrue(res["ok"])
            confirmed_rules = {f["vuln_class"]: f for f in res["confirmed"]}
            self.assertEqual(
                set(confirmed_rules.keys()),
                {"exposed_env", "exposed_git_head", "exposed_swagger", "exposed_admin"},
            )

            # Record to ledger and generate security_report.md
            incident_ledger.record_incidents("https://demo.example", res["confirmed"], ledger_path=ledger)
            rep = security_report.generate_domain_security_report(
                "https://demo.example",
                ledger_path=ledger,
                scope_path=scope_file,
                report_dir=rep_dir,
            )
            ledger_txt = ledger.read_text()
            report_txt = Path(rep["path"]).read_text()

            # Secrets MUST NEVER appear in findings, ledger, or report
            self.assertNotIn(raw_secret, json.dumps(res["confirmed"]))
            self.assertNotIn(raw_jwt, json.dumps(res["confirmed"]))
            self.assertNotIn(raw_secret, ledger_txt)
            self.assertNotIn(raw_jwt, ledger_txt)
            self.assertNotIn(raw_secret, report_txt)
            self.assertNotIn(raw_jwt, report_txt)
            self.assertIn("[REDACTED]", ledger_txt)
            self.assertIn("[REDACTED]", report_txt)


class TestCliActionFirstWorkflow(unittest.TestCase):
    def test_scan_verify_report_and_igm_silence(self):
        hsts_patched = {"enabled": False}

        def fake_fetch(url: str, method: str = "GET", headers=None, timeout_s: float = 10.0) -> HttpResponse:
            if "frugal-check" in url:
                return HttpResponse(url, 200, {"content-type": "text/html"}, "text/html", SPA_HTML, 15)
            hdrs = {
                "content-type": "text/html",
                "x-content-type-options": "nosniff",
                "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
                "x-frame-options": "DENY",
            }
            if hsts_patched["enabled"]:
                hdrs["strict-transport-security"] = "max-age=31536000; includeSubDomains"
            return HttpResponse(url, 200, hdrs, "text/html", SPA_HTML, 20)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            scope_file = t / "scope.json"
            ledger = t / "incidents.jsonl"
            rep_dir = t / "reports"
            cands = t / "candidates"
            cands.mkdir()
            (cands / "UPGRADE_REQUEST-deadbeef1234.json").write_text(json.dumps({
                "request_id": "UPGRADE_REQUEST-deadbeef1234",
                "target": "https://demo.example",
                "arsenal_item_id": "http_endpoint_enum",
                "friction_type": "rate_limited",
                "evidence_summary": "429",
                "suggested_upgrade_kind": "tool_profile",
                "status": "open",
            }))
            scope_file.write_text(json.dumps({
                "allowlisted_hosts": ["demo.example"],
                "allowlisted_cidrs": [],
                "allowlisted_urls": ["https://demo.example"],
                "blocked_cidrs": list(scope.DEFAULT_BLOCKED_CIDRS),
                "max_rps": 5.0,
                "max_concurrency": 2,
                "max_duration_s": 60,
            }))

            # 1. frugal scan https://demo.example
            buf = io.StringIO()
            with mock.patch.object(verifier, "default_fetch", side_effect=fake_fetch):
                with contextlib.redirect_stdout(buf):
                    rc = cli_entry([
                        "scan", "https://demo.example",
                        "--scope-file", str(scope_file),
                        "--ledger", str(ledger),
                        "--report-dir", str(rep_dir),
                    ])
            out = buf.getvalue()
            self.assertEqual(rc, 0)
            self.assertIn("missing_hsts", out)
            self.assertIn("4 FALSE_POSITIVE suppressed", out)
            self.assertNotIn("UPGRADE_REQUEST", out)
            self.assertNotIn("awaiting_approval", out.lower())

            open_incs = incident_ledger.query_incidents(status="open", ledger_path=ledger)
            self.assertEqual(len(open_incs), 1)
            inc_id = open_incs[0]["incident_id"]
            self.assertEqual(open_incs[0]["affected_paths"], ["/", "/robots.txt", "/health", "/api"])

            # 2. frugal verify <inc_id> BEFORE patch -> STILL OPEN (rc=1)
            buf = io.StringIO()
            with mock.patch.object(verifier, "default_fetch", side_effect=fake_fetch):
                with contextlib.redirect_stdout(buf):
                    rc = cli_entry([
                        "verify", inc_id,
                        "--scope-file", str(scope_file),
                        "--ledger", str(ledger),
                        "--report-dir", str(rep_dir),
                    ])
            self.assertEqual(rc, 1)
            self.assertIn("STILL OPEN", buf.getvalue())
            self.assertNotIn("UPGRADE_REQUEST", buf.getvalue())

            # 3. Apply patch -> frugal verify <inc_id> transitions OPEN -> MITIGATED (rc=0)
            hsts_patched["enabled"] = True
            buf = io.StringIO()
            with mock.patch.object(verifier, "default_fetch", side_effect=fake_fetch):
                with contextlib.redirect_stdout(buf):
                    rc = cli_entry([
                        "verify", inc_id,
                        "--scope-file", str(scope_file),
                        "--ledger", str(ledger),
                        "--report-dir", str(rep_dir),
                    ])
            self.assertEqual(rc, 0)
            self.assertIn("FIXED", buf.getvalue())
            rec = incident_ledger.get_incident(inc_id, ledger_path=ledger)
            self.assertEqual(rec["status"], "mitigated")

            # 4. Regression check via verify --all --include-mitigated
            hsts_patched["enabled"] = False
            buf = io.StringIO()
            with mock.patch.object(verifier, "default_fetch", side_effect=fake_fetch):
                with contextlib.redirect_stdout(buf):
                    rc = cli_entry([
                        "verify", "--all", "--include-mitigated",
                        "--scope-file", str(scope_file),
                        "--ledger", str(ledger),
                        "--report-dir", str(rep_dir),
                    ])
            self.assertEqual(rc, 1)
            self.assertIn("REGRESSED", buf.getvalue())

            # 5. frugal report https://demo.example --json
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_entry([
                    "report", "https://demo.example", "--json",
                    "--scope-file", str(scope_file),
                    "--ledger", str(ledger),
                    "--report-dir", str(rep_dir),
                ])
            self.assertEqual(rc, 0)
            rep_json = json.loads(buf.getvalue())
            self.assertTrue(Path(rep_json["path"]).is_file())
            self.assertEqual(rep_json["domain"], "demo.example")

            # 6. Explicit frugal igm status surfaces upgrade request
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_entry(["igm", "status", "--candidates-dir", str(cands)])
            self.assertEqual(rc, 0)
            self.assertIn("UPGRADE_REQUEST-deadbeef1234", buf.getvalue())

    def test_zero_arg_tty_quickstart_and_valid_frugal_tui_attributes(self):
        import importlib
        import re
        import frugal_tui
        cli_main_mod = importlib.import_module("cli.main")

        # Verify zero-arg TTY quickstart renders cleanly without AttributeError
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main_mod._print_cli_quickstart()
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("frugal scan", out)
        self.assertIn("frugal verify", out)
        self.assertIn("frugal tui", out)

        # Verify every `tui.<ATTR>` attribute referenced in cli/ code exists on frugal_tui
        valid = set(dir(frugal_tui))
        pat = re.compile(r"(?<!\.)\btui\.([A-Za-z_][A-Za-z0-9_]*)")
        missing: list[str] = []
        for p in sorted((ROOT / "cli").rglob("*.py")):
            if p.name == "__init__.py":
                continue
            for idx, line in enumerate(p.read_text().splitlines(), 1):
                code_part = line.split("#", 1)[0]
                for m in pat.finditer(code_part):
                    attr = m.group(1)
                    if attr not in valid:
                        missing.append(f"{p.relative_to(ROOT)}:{idx}: tui.{attr}")
        self.assertEqual(missing, [], f"Undefined frugal_tui attributes found: {missing}")


if __name__ == "__main__":
    unittest.main()
