"""Unit tests for Phase 2: Loophole Highlighting & Coverage Reporter."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "reporter"))

import loophole_report  # noqa: E402


class TestReporter(unittest.TestCase):
    def test_correlates_open_awaiting_approval_and_patched_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            scan_path = t / "latest.json"
            cands = t / "candidates"
            verdicts = t / "verdicts"
            approvals = t / "approvals"
            ledger = t / "version_ledger.jsonl"
            state = t / "state.json"
            reports_dir = t / "reports"

            for d in (cands, verdicts, approvals):
                d.mkdir(parents=True)

            # Synthetic prober latest.json
            scan_path.write_text(json.dumps({
                "scan_id": "SCAN-TEST",
                "scanned_at": "2026-11-30T10:00:00Z",
                "mode": "log_replay",
                "summary": {
                    "total_probes": 3,
                    "attacks_total": 2,
                    "attacks_caught": 1,
                    "benign_total": 1,
                    "false_positives": 0,
                    "loopholes_found": 1,
                },
                "results": [
                    {
                        "probe_id": "PROBE-001",
                        "title": "Single IP",
                        "status": "PASS (TP)",
                        "is_loophole": False,
                        "severity": "medium",
                        "mitre_attack": "T1110.001",
                        "resolved_target": "lab/tools/baseline-ssh-detector/live.py",
                        "target_kind": "live",
                    },
                    {
                        "probe_id": "PROBE-003",
                        "title": "Password spray",
                        "status": "LOOPHOLE (FN)",
                        "is_loophole": True,
                        "severity": "high",
                        "mitre_attack": "T1110.003",
                        "resolved_target": "lab/tools/baseline-ssh-detector/live.py",
                        "target_kind": "live",
                    },
                    {
                        "probe_id": "PROBE-006",
                        "title": "Benign traffic",
                        "status": "PASS (TN)",
                        "is_loophole": False,
                        "severity": "high",
                        "mitre_attack": None,
                        "resolved_target": "lab/tools/baseline-ssh-detector/live.py",
                        "target_kind": "live",
                    },
                ],
            }))

            # 1. Open loophole (no candidate)
            (cands / "FINDING-PROBE-003.md").write_text(
                "# Finding (PROBE-003): Password spray\n\n"
                "**Type:** false_negative\n**Severity:** high\n**Source tool:** `detect.py`\n"
                "**Probe ID:** `PROBE-003`\n"
            )

            # 2. Awaiting human approval
            (cands / "FINDING-PROBE-004.md").write_text(
                "# Finding (PROBE-004): IPv6\n\n**Type:** false_negative\n**Severity:** high\n"
            )
            c4 = cands / "CAND-004"
            c4.mkdir()
            (c4 / "candidate.json").write_text(json.dumps({
                "id": "CAND-004",
                "finding_id": "FINDING-PROBE-004",
                "created_at": "2026-11-30T10:01:00Z",
            }))
            (verdicts / "VERDICT-aaaa1111.json").write_text(json.dumps({
                "verdict_id": "VERDICT-aaaa1111",
                "candidate_id": "CAND-004",
                "verdict": "approved_for_human_review",
                "evaluated_at": "2026-11-30T10:02:00Z",
            }))

            # 3. Patched (deployed in ledger)
            (cands / "FINDING-001.md").write_text(
                "# Finding #001: Distributed SSH\n\n**Type:** false_negative\n"
            )
            c1 = cands / "CAND-001"
            c1.mkdir()
            (c1 / "candidate.json").write_text(json.dumps({
                "id": "CAND-001",
                "finding_id": "FINDING-001",
                "created_at": "2026-11-30T09:00:00Z",
            }))
            (verdicts / "VERDICT-bbbb2222.json").write_text(json.dumps({
                "verdict_id": "VERDICT-bbbb2222",
                "candidate_id": "CAND-001",
                "verdict": "approved_for_human_review",
                "evaluated_at": "2026-11-30T09:01:00Z",
            }))
            (approvals / "VERDICT-bbbb2222.json").write_text(json.dumps({
                "verdict_id": "VERDICT-bbbb2222",
                "approved_by": "shadowe",
            }))
            ledger.write_text(json.dumps({
                "deploy_id": "DEPLOY-1234",
                "verdict_id": "VERDICT-bbbb2222",
                "candidate_id": "CAND-001",
            }) + "\n")

            report = loophole_report.build_report(
                latest_scan_path=scan_path,
                candidates_dir=cands,
                verdicts_dir=verdicts,
                approvals_dir=approvals,
                ledger_path=ledger,
                state_path=state,
            )

            self.assertEqual(report["coverage"]["attacks_caught"], 1)
            self.assertEqual(report["coverage"]["attacks_total"], 2)
            self.assertEqual(report["coverage"]["attack_coverage_pct"], 50.0)
            self.assertEqual(report["coverage"]["open_loopholes"], 1)

            by_fid = {f["finding_id"]: f for f in report["findings"]}
            self.assertEqual(by_fid["FINDING-PROBE-003"]["stage"], "OPEN LOOPHOLE")
            self.assertEqual(by_fid["FINDING-PROBE-004"]["stage"], "AWAITING APPROVAL")
            self.assertEqual(by_fid["FINDING-001"]["stage"], "PATCHED")

            # Actionable next steps must surface the exact human_approval command
            joined_actions = "\n".join(report["next_actions"])
            self.assertIn("human_approval.py VERDICT-aaaa1111", joined_actions)
            self.assertIn("orchestrator/run_cycle.py", joined_actions)

            md_path, json_path = loophole_report.write_reports(report, reports_dir=reports_dir)
            self.assertTrue(md_path.exists())
            self.assertTrue(json_path.exists())
            md_text = md_path.read_text()
            self.assertIn("LOOPHOLE - FN", md_text)
            self.assertIn("AWAITING APPROVAL", md_text)
            self.assertIn("PATCHED", md_text)


if __name__ == "__main__":
    unittest.main()
