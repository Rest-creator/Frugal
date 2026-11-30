"""Unit tests for Phase 1: Proactive Loophole Prober (prober/run_probes.py)."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "prober"))

import run_probes  # noqa: E402


BASELINE_TOOL = ROOT / "lab" / "tools" / "baseline-ssh-detector" / "detect.py"
CAND001_TOOL = ROOT / "candidates" / "CAND-001-distributed-ssh-bruteforce" / "detect.py"
SSH_TOOL_REL = "lab/tools/baseline-ssh-detector/detect.py"


class TestProber(unittest.TestCase):
    def test_baseline_flags_four_loopholes_and_emits_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            results_dir = tmp_path / "results"
            candidates_dir = tmp_path / "candidates"

            scan = run_probes.run_all_probes(
                results_dir=results_dir,
                candidates_dir=candidates_dir,
                override_target=BASELINE_TOOL,
                target_tool_filter=SSH_TOOL_REL,
                emit_findings=True,
            )

            by_id = {r["probe_id"]: r for r in scan["results"]}
            self.assertEqual(by_id["PROBE-001-single-ip-bruteforce"]["status"], "PASS (TP)")
            self.assertEqual(by_id["PROBE-002-distributed-bruteforce"]["status"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-003-password-spray"]["status"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-004-ipv6-bruteforce"]["status"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-005-publickey-auth-spray"]["status"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-006-benign-normal-logins"]["status"], "PASS (TN)")

            self.assertEqual(scan["summary"]["attacks_caught"], 1)
            self.assertEqual(scan["summary"]["attacks_total"], 5)
            self.assertEqual(scan["summary"]["false_positives"], 0)
            self.assertEqual(scan["summary"]["loopholes_found"], 4)
            self.assertEqual(scan["summary"]["findings_emitted"], 4)
            self.assertTrue((results_dir / "latest.json").exists())

            emitted_files = sorted(candidates_dir.glob("FINDING-*.md"))
            self.assertEqual(len(emitted_files), 4)

            # Second pass must deduplicate rather than emit duplicates.
            scan2 = run_probes.run_all_probes(
                results_dir=results_dir,
                candidates_dir=candidates_dir,
                override_target=BASELINE_TOOL,
                target_tool_filter=SSH_TOOL_REL,
                emit_findings=True,
            )
            self.assertEqual(scan2["summary"]["findings_emitted"], 0)
            self.assertEqual(scan2["summary"]["findings_already_open"], 4)
            self.assertEqual(len(list(candidates_dir.glob("FINDING-*.md"))), 4)

    def test_cand001_closes_distributed_loophole_but_exposes_three_more(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scan = run_probes.run_all_probes(
                results_dir=tmp_path / "results",
                candidates_dir=tmp_path / "candidates",
                override_target=CAND001_TOOL,
                target_tool_filter=SSH_TOOL_REL,
                emit_findings=False,
            )

            by_id = {r["probe_id"]: r for r in scan["results"]}
            self.assertEqual(by_id["PROBE-001-single-ip-bruteforce"]["status"], "PASS (TP)")
            self.assertEqual(by_id["PROBE-002-distributed-bruteforce"]["status"], "PASS (TP)")
            self.assertEqual(by_id["PROBE-003-password-spray"]["status"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-004-ipv6-bruteforce"]["status"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-005-publickey-auth-spray"]["status"], "LOOPHOLE (FN)")
            self.assertEqual(by_id["PROBE-006-benign-normal-logins"]["status"], "PASS (TN)")
            self.assertEqual(scan["summary"]["attacks_caught"], 2)
            self.assertEqual(scan["summary"]["loopholes_found"], 3)
            # --no-emit must not write any finding files
            self.assertFalse((tmp_path / "candidates").exists())

    def test_degenerate_always_alert_detector_flagged_as_false_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            noisy_detector = tmp_path / "always_alert.py"
            noisy_detector.write_text('print("ALERT: everything is bad")\n')

            scan = run_probes.run_all_probes(
                results_dir=tmp_path / "results",
                candidates_dir=tmp_path / "candidates",
                override_target=noisy_detector,
                target_tool_filter=SSH_TOOL_REL,
                emit_findings=True,
            )

            by_id = {r["probe_id"]: r for r in scan["results"]}
            benign = by_id["PROBE-006-benign-normal-logins"]
            self.assertEqual(benign["status"], "LOOPHOLE (FP)")
            self.assertEqual(benign["finding_type"], "false_positive")
            self.assertEqual(scan["summary"]["false_positives"], 1)
            self.assertEqual(scan["summary"]["findings_emitted"], 1)


if __name__ == "__main__":
    unittest.main()
