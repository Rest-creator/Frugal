"""Unit tests for Phase 1: Deduplicated Timestamped Incident Ledger."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "reporter"))

import incident_ledger  # noqa: E402


class TestIncidentLedger(unittest.TestCase):
    def test_deterministic_fingerprint(self):
        id1, fp1 = incident_ledger.compute_fingerprint("http://10.211.55.10", "cors_wildcard", "/api", "web-headers-tls")
        id2, fp2 = incident_ledger.compute_fingerprint("http://10.211.55.10", "cors_wildcard", "/api", "web-headers-tls")
        id3, _ = incident_ledger.compute_fingerprint("http://10.211.55.10", "missing_hsts", "/api", "web-headers-tls")
        self.assertEqual(id1, id2)
        self.assertEqual(fp1, fp2)
        self.assertTrue(id1.startswith("INC-"))
        self.assertEqual(len(id1), 16)
        self.assertNotEqual(id1, id3)

    def test_upsert_mitigate_reopen_and_markdown_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ledger = t / "incidents.jsonl"
            md_out = t / "incidents.md"

            finding_a = {
                "vuln_class": "cors_wildcard",
                "title": "Wildcard CORS with credentials",
                "severity": "high",
                "location": "/api/auth",
                "tool_id": "web-headers-tls",
                "angle": {"profile": "default"},
                "evidence": {"snippet": "Access-Control-Allow-Origin: *", "artifact": "prober/results/latest.json"},
                "remediation": "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
            }
            finding_b = {
                "vuln_class": "missing_hsts",
                "title": "Missing HSTS header",
                "severity": "medium",
                "location": "/",
                "tool_id": "web-headers-tls",
                "evidence": "No Strict-Transport-Security header",
            }

            # 1. Initial creation
            r1 = incident_ledger.record_incidents(
                "http://10.211.55.10", [finding_a, finding_b], ledger_path=ledger, now="2026-12-10T01:00:00Z"
            )
            self.assertEqual(len(r1["created"]), 2)
            self.assertEqual(r1["updated"], [])

            # 2. Repeat detection increments occurrence_count & bumps last_seen
            r2 = incident_ledger.record_incidents(
                "http://10.211.55.10", [finding_a], ledger_path=ledger, now="2026-12-10T02:00:00Z"
            )
            self.assertEqual(len(r2["updated"]), 1)
            inc_a = incident_ledger.query_incidents(severity="high", ledger_path=ledger)[0]
            self.assertEqual(inc_a["first_seen"], "2026-12-10T01:00:00Z")
            self.assertEqual(inc_a["last_seen"], "2026-12-10T02:00:00Z")
            self.assertEqual(inc_a["occurrence_count"], 2)

            # 3. Reconcile mitigated: only finding_a was active -> finding_b becomes mitigated
            mitigated = incident_ledger.reconcile_mitigated(
                "http://10.211.55.10",
                "web-headers-tls",
                {inc_a["fingerprint"]},
                ledger_path=ledger,
                now="2026-12-10T03:00:00Z",
            )
            self.assertEqual(len(mitigated), 1)
            mit_records = incident_ledger.query_incidents(status="mitigated", ledger_path=ledger)
            self.assertEqual(len(mit_records), 1)
            self.assertEqual(mit_records[0]["mitigated_at"], "2026-12-10T03:00:00Z")

            # 4. Regression reopens mitigated finding_b
            r3 = incident_ledger.record_incidents(
                "http://10.211.55.10", [finding_b], ledger_path=ledger, now="2026-12-10T04:00:00Z"
            )
            self.assertEqual(len(r3["reopened"]), 1)
            open_records = incident_ledger.query_incidents(status="open", ledger_path=ledger)
            self.assertEqual(len(open_records), 2)
            self.assertEqual(open_records[0]["severity"], "high")  # sorted by severity
            self.assertEqual(open_records[1]["severity"], "medium")
            self.assertIsNone(open_records[1]["mitigated_at"])

            # 5. Markdown export
            exported = incident_ledger.render_markdown(output_path=md_out, ledger_path=ledger)
            self.assertTrue(exported.exists())
            md_text = exported.read_text()
            self.assertIn("# Frugal Incident Report Ledger", md_text)
            self.assertIn("Wildcard CORS with credentials", md_text)
            self.assertIn("Missing HSTS header", md_text)


if __name__ == "__main__":
    unittest.main()
