"""Unit tests for Phase 2: Adversarial Runner, Chain Piping & Friction Detector."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402
from prober import adversarial_runner  # noqa: E402
from reporter import incident_ledger  # noqa: E402


class TestAdversarialRunner(unittest.TestCase):
    def _lab_policy(self) -> dict:
        return {
            "allowlisted_hosts": ["victim"],
            "allowlisted_cidrs": ["10.211.55.0/24"],
            "allowlisted_urls": ["http://10.211.55.10:8080"],
            "blocked_cidrs": list(scope.DEFAULT_BLOCKED_CIDRS),
            "max_rps": 5.0,
            "max_concurrency": 2,
            "max_duration_s": 60,
        }

    def test_out_of_scope_target_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            res = adversarial_runner.execute_arsenal_item(
                "web-baseline-headers",
                "https://unauthorized.example.com",
                scope_policy=self._lab_policy(),
                live_dir=t / "live",
                ledger_path=t / "incidents.jsonl",
                candidates_dir=t / "candidates",
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res["blocked"])
            self.assertIn("SCOPE BLOCKED", res["error"])

    def test_chain_pipes_discovered_surfaces_and_reconciles_incidents(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            live_dir = t / "live"
            ledger = t / "incidents.jsonl"
            cands = t / "candidates"
            seen_profile_targets: list[str] = []

            def fake_probe_exec(item, target, angle, **_kw):
                return {
                    "ok": True,
                    "error": None,
                    "tool_ids": [item["id"]],
                    "events": [
                        {"type": "surface", "url": "http://10.211.55.10:8080/api", "status_code": 200},
                        {"type": "surface", "url": "http://10.211.55.10:8080/admin", "status_code": 200},
                    ],
                }

            def fake_profile_exec_pass1(item, target, angle, **_kw):
                seen_profile_targets.append(target)
                return {
                    "ok": True,
                    "error": None,
                    "tool_ids": ["web-headers-tls"],
                    "events": [
                        {
                            "type": "finding",
                            "vuln_class": "missing_hsts",
                            "title": "Missing HSTS",
                            "severity": "medium",
                            "location": target,
                            "tool_id": "web-headers-tls",
                        }
                    ],
                }

            res1 = adversarial_runner.execute_arsenal_item(
                "web-recon-to-header-audit",
                "http://10.211.55.10:8080",
                scope_policy=self._lab_policy(),
                live_dir=live_dir,
                ledger_path=ledger,
                candidates_dir=cands,
                probe_executor=fake_probe_exec,
                profile_executor=fake_profile_exec_pass1,
            )
            self.assertTrue(res1["ok"])
            self.assertEqual(seen_profile_targets, ["http://10.211.55.10:8080/api", "http://10.211.55.10:8080/admin"])
            # Deduplicated by (target, rule_id, severity): 1 incident listing both affected paths
            self.assertEqual(len(res1["incidents"]["created"]), 1)
            open_recs = incident_ledger.query_incidents(status="open", ledger_path=ledger)
            self.assertEqual(len(open_recs), 1)
            self.assertEqual(open_recs[0]["affected_paths"], ["/api", "/admin"])

            # Second pass: findings fixed -> reconcile_mitigated flips the incident to mitigated
            def fake_profile_exec_clean(item, target, angle, **_kw):
                return {"ok": True, "error": None, "tool_ids": ["web-headers-tls"], "events": []}

            res2 = adversarial_runner.execute_arsenal_item(
                "web-recon-to-header-audit",
                "http://10.211.55.10:8080",
                scope_policy=self._lab_policy(),
                live_dir=live_dir,
                ledger_path=ledger,
                candidates_dir=cands,
                probe_executor=fake_probe_exec,
                profile_executor=fake_profile_exec_clean,
            )
            self.assertTrue(res2["ok"])
            self.assertEqual(len(res2["mitigated"]), 1)
            mit = incident_ledger.query_incidents(status="mitigated", ledger_path=ledger)
            self.assertEqual(len(mit), 1)

    def test_friction_events_emit_deduplicated_upgrade_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            live_dir = t / "live"
            ledger = t / "incidents.jsonl"
            cands = t / "candidates"

            def fake_probe_with_friction(item, target, angle, **_kw):
                return {
                    "ok": True,
                    "error": None,
                    "tool_ids": [item["id"]],
                    "events": [
                        {
                            "type": "friction",
                            "friction_type": "waf_blocked",
                            "evidence_summary": "HTTP 403 blocked on GET /admin",
                            "suggested_upgrade_kind": "tool_profile",
                        },
                        {
                            "type": "friction",
                            "friction_type": "rate_limited",
                            "evidence_summary": "HTTP 429 rate-limited on GET /api",
                            "suggested_upgrade_kind": "tool_profile",
                        },
                        {"type": "surface", "url": "http://10.211.55.10:8080/graphql", "status_code": 200},
                    ],
                }

            res = adversarial_runner.execute_arsenal_item(
                "http_endpoint_enum",
                "http://10.211.55.10:8080",
                scope_policy=self._lab_policy(),
                live_dir=live_dir,
                ledger_path=ledger,
                candidates_dir=cands,
                probe_executor=fake_probe_with_friction,
            )
            ftypes = {u["friction_type"] for u in res["upgrade_requests"]}
            self.assertEqual(ftypes, {"waf_blocked", "rate_limited", "unexplored_surface"})
            req_files = list(cands.glob("UPGRADE_REQUEST-*.json"))
            self.assertEqual(len(req_files), 3)

            # Re-running same friction must deduplicate (already_open, still 3 files)
            res2 = adversarial_runner.execute_arsenal_item(
                "http_endpoint_enum",
                "http://10.211.55.10:8080",
                scope_policy=self._lab_policy(),
                live_dir=live_dir,
                ledger_path=ledger,
                candidates_dir=cands,
                probe_executor=fake_probe_with_friction,
            )
            self.assertTrue(all(u["action"] == "already_open" for u in res2["upgrade_requests"]))
            self.assertEqual(len(list(cands.glob("UPGRADE_REQUEST-*.json"))), 3)

            sample = json.loads(req_files[0].read_text())
            for field in ("request_id", "target", "arsenal_item_id", "friction_type", "evidence_summary", "suggested_upgrade_kind", "observed_at", "status"):
                self.assertIn(field, sample)


if __name__ == "__main__":
    unittest.main()
