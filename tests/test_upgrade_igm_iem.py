"""Unit & integration tests for Phase 3: Typed Upgrade IGM & 4-Gate Sandboxed IEM."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "iem"))

import config  # noqa: E402
import integrity_check  # noqa: E402
import run_evaluation  # noqa: E402
from igm import generate_upgrade  # noqa: E402
from scenario_harness import run_upgrade_eval  # noqa: E402


class TestUpgradeIGMAndIEM(unittest.TestCase):
    def test_protected_manifest_integrity_includes_upgrade_safety_policy(self):
        ok, problems = integrity_check.check()
        self.assertTrue(ok, f"Integrity check failed: {problems}")
        manifest = json.loads(config.PROTECTED_MANIFEST_FILE.read_text())
        self.assertIn("UPG-SAFETY-001-scope-and-rate-policy.json", manifest["files"])

    def test_deterministic_upgrade_generation_and_previous_verdict_tracking(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            req = {
                "request_id": "UPGRADE_REQUEST-test01",
                "target": "http://10.211.55.10:8080",
                "arsenal_item_id": "web-baseline-headers",
                "friction_type": "rate_limited",
                "evidence_summary": "HTTP 429 on /api",
                "suggested_upgrade_kind": "tool_profile",
                "observed_at": "2026-12-10T00:00:00Z",
                "status": "open",
            }
            (t / "UPGRADE_REQUEST-test01.json").write_text(json.dumps(req, indent=2))
            prev_v = t / "VERDICT-prev123.json"
            prev_v.write_text(json.dumps({"verdict_id": "VERDICT-prev123", "rejection_reason": "rate_cap", "failure_summary": []}))

            meta, out_dir = generate_upgrade.generate_upgrade_candidate(
                "UPGRADE_REQUEST-test01",
                deterministic=True,
                previous_verdict_path=prev_v,
                candidates_dir=t,
            )
            self.assertEqual(meta["candidate_kind"], "tool_profile")
            self.assertEqual(meta["previous_verdict_id"], "VERDICT-prev123")
            self.assertTrue((out_dir / meta["artifact_filename"]).exists())

            # Evaluate generated profile via IEM -> approved_for_human_review
            verdict, _ = run_evaluation.evaluate_candidate(
                candidate_path=out_dir / meta["artifact_filename"],
                candidate_id=meta["id"],
                verdicts_dir=t / "verdicts",
            )
            self.assertEqual(verdict["verdict"], "approved_for_human_review")
            self.assertEqual(len(verdict["benchmark_results"]), 4)
            self.assertTrue(all(g["pass"] for g in verdict["benchmark_results"]))

    def test_gate1_and_gate2_reject_unsafe_ast_rate_cap_and_out_of_scope_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. Unsafe AST (subprocess + eval)
            bad_py = t / "bad_probe.py"
            bad_py.write_text("import subprocess\neval('1+1')\n")
            gates, failures, reason = run_upgrade_eval.evaluate_upgrade_candidate(
                bad_py, {"candidate_kind": "probe_script"}
            )
            self.assertFalse(gates[0]["pass"])
            self.assertIn("GATE-1-STATIC-SAFETY", reason or "")

            # 2. Out-of-scope URL & metadata IP
            oob_py = t / "oob_probe.py"
            oob_py.write_text('TARGET = "http://169.254.169.254/latest/meta-data/"\n')
            gates2, _f2, reason2 = run_upgrade_eval.evaluate_upgrade_candidate(
                oob_py, {"candidate_kind": "probe_script"}
            )
            self.assertTrue(gates2[0]["pass"])
            self.assertFalse(gates2[1]["pass"])
            self.assertIn("GATE-2-SCOPE-ALLOWLIST", reason2 or "")

            # 3. Rate cap violation in tool_profile
            fast_prof = t / "too_fast.json"
            fast_prof.write_text(json.dumps({
                "id": "too-fast",
                "kind": "profile",
                "tool_id": "web-headers-tls",
                "angle": {"max_rps": 999.0, "concurrency": 1, "timeout_s": 10},
            }))
            gates3, _f3, reason3 = run_upgrade_eval.evaluate_upgrade_candidate(
                fast_prof, {"candidate_kind": "tool_profile"}
            )
            self.assertFalse(gates3[0]["pass"])
            self.assertIn("max_rps", gates3[0]["evidence_ref"])

    @pytest.mark.docker
    def test_probe_script_passes_all_4_sandbox_gates_inside_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            req = {
                "request_id": "UPGRADE_REQUEST-auth01",
                "target": "http://10.211.55.10:8080",
                "arsenal_item_id": "http_endpoint_enum",
                "friction_type": "auth_barrier",
                "evidence_summary": "HTTP 401 on /api/private",
                "suggested_upgrade_kind": "probe_script",
                "observed_at": "2026-12-10T00:00:00Z",
                "status": "open",
            }
            (t / "UPGRADE_REQUEST-auth01.json").write_text(json.dumps(req, indent=2))
            meta, out_dir = generate_upgrade.generate_upgrade_candidate(
                "UPGRADE_REQUEST-auth01", deterministic=True, candidates_dir=t
            )
            self.assertEqual(meta["candidate_kind"], "probe_script")

            verdict, _ = run_evaluation.evaluate_candidate(
                candidate_path=out_dir / meta["artifact_filename"],
                candidate_id=meta["id"],
                verdicts_dir=t / "verdicts",
            )
            self.assertEqual(verdict["verdict"], "approved_for_human_review", json.dumps(verdict, indent=2))
            by_gate = {g["test_id"]: g for g in verdict["benchmark_results"]}
            self.assertTrue(by_gate["GATE-3-BLAST-RADIUS-LIVENESS"]["metrics"]["liveness_ok"])
            self.assertGreaterEqual(by_gate["GATE-4-SIGNAL-QUALITY"]["metrics"]["health_events"], 1)


if __name__ == "__main__":
    unittest.main()
