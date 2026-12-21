"""Unit & integration tests for Phase 3: Arsenal Deploy, Rollback & Orchestrator."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "iem"))
sys.path.insert(0, str(ROOT / "deploy_actor"))
sys.path.insert(0, str(ROOT / "orchestrator"))

import config  # noqa: E402
import deploy as deploy_mod  # noqa: E402
import rollback as rollback_mod  # noqa: E402
import run_cycle  # noqa: E402
import run_evaluation  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from igm import generate_upgrade  # noqa: E402


class TestArsenalDeployRollbackAndOrchestrator(unittest.TestCase):
    def _approve(self, approvals_dir: Path, verdict: dict) -> None:
        approvals_dir.mkdir(parents=True, exist_ok=True)
        (approvals_dir / f"{verdict['verdict_id']}.json").write_text(json.dumps({
            "verdict_id": verdict["verdict_id"],
            "candidate_id": verdict["candidate_id"],
            "approved_by": "shadowe",
            "approved_at": "2026-12-10T00:00:00Z",
            "notes": "Phase 3 test approval",
        }, indent=2))

    def test_dual_gated_deploy_and_rollback_for_profile_and_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cands = t / "candidates"
            verdicts = t / "verdicts"
            approvals = t / "approvals"
            backups = t / "backups"
            ledger = t / "version_ledger.jsonl"
            live_arsenal = t / "arsenal_live"
            cands.mkdir(parents=True)

            # 1. Overwrite existing profile (`web-baseline-headers`) -> backup & restore on rollback
            req_prof = {
                "request_id": "UPGRADE_REQUEST-prof01",
                "target": "http://10.211.55.10:8080",
                "arsenal_item_id": "web-baseline-headers",
                "friction_type": "rate_limited",
                "evidence_summary": "429 on /api",
                "suggested_upgrade_kind": "tool_profile",
                "observed_at": "2026-12-10T00:00:00Z",
                "status": "open",
            }
            (cands / "UPGRADE_REQUEST-prof01.json").write_text(json.dumps(req_prof))
            meta_p, dir_p = generate_upgrade.generate_upgrade_candidate(
                "UPGRADE_REQUEST-prof01", deterministic=True, candidates_dir=cands, live_dir=live_arsenal
            )
            v_p, _ = run_evaluation.evaluate_candidate(dir_p / meta_p["artifact_filename"], meta_p["id"], verdicts_dir=verdicts)
            self.assertEqual(v_p["verdict"], "approved_for_human_review")

            # Blocked without human approval (ADR-005)
            self.assertFalse(deploy_mod.deploy(
                v_p["verdict_id"], verdicts_dir=verdicts, approvals_dir=approvals,
                backups_dir=backups, ledger_path=ledger, arsenal_live_dir=live_arsenal,
            ))

            # Approved -> deploys to arsenal/live/profiles/ without touching arsenal/default/
            self._approve(approvals, v_p)
            self.assertTrue(deploy_mod.deploy(
                v_p["verdict_id"], verdicts_dir=verdicts, approvals_dir=approvals,
                backups_dir=backups, ledger_path=ledger, arsenal_live_dir=live_arsenal,
            ))
            upgraded_item = arsenal_registry.get_arsenal_item("web-baseline-headers", live_dir=live_arsenal)
            self.assertEqual(upgraded_item["version"], "1.1.0")
            self.assertEqual(upgraded_item["source"], "upgraded")
            default_data = json.loads((config.ARSENAL_DEFAULT_DIR / "profiles" / "web-baseline-headers.json").read_text())
            self.assertEqual(default_data["version"], "1.0.0")

            # Rollback restores 1.0.0 default from backup
            entry_p = json.loads(ledger.read_text().splitlines()[-1])
            self.assertFalse(entry_p["was_new"])
            self.assertTrue(rollback_mod.rollback(entry_p["deploy_id"], ledger_path=ledger))
            restored = arsenal_registry.get_arsenal_item("web-baseline-headers", live_dir=live_arsenal)
            self.assertEqual(restored["version"], "1.0.0")
            self.assertEqual(restored["source"], "default")

            # 2. Brand-new tool_chain -> was_new=True -> rollback removes file cleanly
            req_chain = {
                "request_id": "UPGRADE_REQUEST-chain01",
                "target": "http://10.211.55.10:8080",
                "arsenal_item_id": "http_endpoint_enum",
                "friction_type": "unexplored_surface",
                "evidence_summary": "Found /graphql",
                "suggested_upgrade_kind": "tool_chain",
                "observed_at": "2026-12-10T00:00:00Z",
                "status": "open",
            }
            (cands / "UPGRADE_REQUEST-chain01.json").write_text(json.dumps(req_chain))
            meta_c, dir_c = generate_upgrade.generate_upgrade_candidate(
                "UPGRADE_REQUEST-chain01", deterministic=True, candidates_dir=cands, live_dir=live_arsenal
            )
            v_c, _ = run_evaluation.evaluate_candidate(dir_c / meta_c["artifact_filename"], meta_c["id"], verdicts_dir=verdicts)
            self._approve(approvals, v_c)
            self.assertTrue(deploy_mod.deploy(
                v_c["verdict_id"], verdicts_dir=verdicts, approvals_dir=approvals,
                backups_dir=backups, ledger_path=ledger, arsenal_live_dir=live_arsenal,
            ))
            chain_live = live_arsenal / "chains" / f"{meta_c['target_arsenal_id']}.json"
            self.assertTrue(chain_live.exists())

            entry_c = json.loads(ledger.read_text().splitlines()[-1])
            self.assertTrue(entry_c["was_new"])
            self.assertTrue(rollback_mod.rollback(entry_c["deploy_id"], ledger_path=ledger))
            self.assertFalse(chain_live.exists())

    def test_orchestrator_discovers_and_advances_upgrade_request_to_awaiting_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cands = t / "candidates"
            cands.mkdir(parents=True)
            req = {
                "request_id": "UPGRADE_REQUEST-orch01",
                "target": "http://10.211.55.10:8080",
                "arsenal_item_id": "web-baseline-headers",
                "friction_type": "waf_blocked",
                "evidence_summary": "403 on /admin",
                "suggested_upgrade_kind": "tool_profile",
                "observed_at": "2026-12-10T00:00:00Z",
                "status": "open",
            }
            (cands / "UPGRADE_REQUEST-orch01.json").write_text(json.dumps(req))

            # Fake IGM + IEM scripts for fast isolated orchestrator state-machine test
            fake_igm = t / "fake_igm.py"
            fake_igm.write_text(
                f"import json, sys\nfrom pathlib import Path\n"
                f"cdir = Path({str(cands)!r}) / 'CAND-UPG-orch1'\ncdir.mkdir(exist_ok=True)\n"
                f"art = cdir / 'web-baseline-headers.json'\nart.write_text('{{\"id\":\"web-baseline-headers\",\"kind\":\"profile\"}}')\n"
                f"meta = {{'id':'CAND-UPG-orch1','candidate_kind':'tool_profile','diff_or_new_artifact':str(art)}}\n"
                f"(cdir / 'candidate.json').write_text(json.dumps(meta))\n"
                f"print('Wrote candidate')\nprint(json.dumps(meta))\n"
            )
            fake_iem = t / "fake_iem.py"
            fake_iem.write_text(
                f"import json, sys\nfrom pathlib import Path\n"
                f"vp = Path({str(t)!r}) / 'VERDICT-orch1.json'\n"
                f"vp.write_text(json.dumps({{'verdict_id':'VERDICT-orch1','verdict':'approved_for_human_review'}}))\n"
                f"print(f'Verdict written: {{vp}}')\n"
            )

            state_path = t / "state.json"
            approvals_dir = t / "approvals"
            s1 = run_cycle.run_cycle(
                generator="deterministic", state_path=state_path, candidates_dir=cands,
                approvals_dir=approvals_dir, igm_script=fake_igm, iem_script=fake_iem, post_deploy_verify=False,
            )
            self.assertEqual(s1["jobs"]["UPGRADE_REQUEST-orch01"]["status"], "igm_done")

            s2 = run_cycle.run_cycle(
                generator="deterministic", state_path=state_path, candidates_dir=cands,
                approvals_dir=approvals_dir, igm_script=fake_igm, iem_script=fake_iem, post_deploy_verify=False,
            )
            self.assertEqual(s2["jobs"]["UPGRADE_REQUEST-orch01"]["status"], "awaiting_approval")

            # Must hold at awaiting_approval with no approval file
            s3 = run_cycle.run_cycle(
                generator="deterministic", state_path=state_path, candidates_dir=cands,
                approvals_dir=approvals_dir, igm_script=fake_igm, iem_script=fake_iem, post_deploy_verify=False,
            )
            self.assertEqual(s3["jobs"]["UPGRADE_REQUEST-orch01"]["status"], "awaiting_approval")


if __name__ == "__main__":
    unittest.main()
