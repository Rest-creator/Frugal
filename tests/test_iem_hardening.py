"""Unit tests for Phase 3: IEM Hardening & Adaptive Benchmark Suite."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "iem"))
sys.path.insert(0, str(ROOT / "deploy_actor"))

import run_evaluation  # noqa: E402
import approve_adaptive_test  # noqa: E402

BASELINE_TOOL = ROOT / "lab" / "tools" / "baseline-ssh-detector" / "detect.py"
CAND001_TOOL = ROOT / "candidates" / "CAND-001-distributed-ssh-bruteforce" / "detect.py"
PROBE_SPRAY = ROOT / "prober" / "probes" / "PROBE-003-password-spray.json"


@pytest.mark.docker
class TestIEMHardening(unittest.TestCase):
    def test_always_alert_detector_rejected_by_benign_protected_benchmark(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            noisy = t / "always_alert.py"
            noisy.write_text('print("ALERT: noisy")\n')

            verdict, v_path = run_evaluation.evaluate_candidate(
                candidate_path=noisy,
                candidate_id="CAND-NOISY",
                adaptive_dir=t / "empty_adaptive",
                verdicts_dir=t / "verdicts",
                baseline_path=BASELINE_TOOL,
            )

            self.assertTrue(v_path.exists())
            self.assertEqual(verdict["verdict"], "rejected")
            self.assertEqual(verdict["rejection_reason"], "one_or_more_protected_benchmarks_failed")

            by_id = {r["test_id"]: r for r in verdict["benchmark_results"]}
            self.assertTrue(by_id["PROT-001-distributed-ssh-bruteforce"]["pass"])
            self.assertFalse(by_id["PROT-002-benign-ssh-no-fp"]["pass"])

            # Failure summary must highlight the exact failing protected test
            failed_ids = [f["test_id"] for f in verdict["failure_summary"]]
            self.assertIn("PROT-002-benign-ssh-no-fp", failed_ids)

            # Regression results must record that baseline passed PROT-002 while candidate regressed
            reg_by_id = {r["test_id"]: r for r in verdict["regression_results"]}
            self.assertTrue(reg_by_id["PROT-002-benign-ssh-no-fp"]["regressed"])

    def test_cand001_passes_both_protected_benchmarks_with_no_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            verdict, _ = run_evaluation.evaluate_candidate(
                candidate_path=CAND001_TOOL,
                candidate_id="CAND-001-distributed-ssh-bruteforce",
                adaptive_dir=t / "empty_adaptive",
                verdicts_dir=t / "verdicts",
                baseline_path=BASELINE_TOOL,
            )

            self.assertEqual(verdict["verdict"], "approved_for_human_review")
            self.assertIsNone(verdict["rejection_reason"])
            self.assertEqual(verdict["failure_summary"], [])
            self.assertEqual(len(verdict["benchmark_results"]), 2)
            self.assertTrue(all(r["pass"] for r in verdict["regression_results"]))

    def test_promoted_adaptive_test_is_executed_by_iem_and_catches_gap(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            adaptive_dir = t / "adaptive"

            promoted = approve_adaptive_test.promote_adaptive_test(
                source_path=PROBE_SPRAY,
                approved_by="shadowe",
                notes="Lock in password spray loophole as permanent adaptive test",
                adaptive_dir=adaptive_dir,
            )
            self.assertTrue(promoted.exists())
            meta = json.loads(promoted.read_text())
            self.assertEqual(meta["id"], "ADAPT-PROBE-003-password-spray")
            self.assertEqual(meta["approval"]["approved_by"], "shadowe")
            self.assertTrue((adaptive_dir / meta["fixture_log"]).exists())

            # CAND-001 passes protected tests but MUST be rejected by the newly promoted adaptive test
            verdict, _ = run_evaluation.evaluate_candidate(
                candidate_path=CAND001_TOOL,
                candidate_id="CAND-001-vs-adaptive",
                adaptive_dir=adaptive_dir,
                verdicts_dir=t / "verdicts",
                baseline_path=BASELINE_TOOL,
            )

            self.assertEqual(verdict["verdict"], "rejected")
            self.assertEqual(verdict["rejection_reason"], "one_or_more_adaptive_benchmarks_failed")
            self.assertEqual(len(verdict["adaptive_results"]), 1)
            self.assertFalse(verdict["adaptive_results"][0]["pass"])
            self.assertEqual(verdict["failure_summary"][0]["test_id"], "ADAPT-PROBE-003-password-spray")


if __name__ == "__main__":
    unittest.main()
