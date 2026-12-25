"""Unit tests for Phase 4: Orchestrator Rejection Feedback & Human-Approval Gate."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "orchestrator"))

import run_cycle  # noqa: E402

CAND001_SOURCE = (ROOT / "candidates" / "CAND-001-distributed-ssh-bruteforce" / "detect.py").read_text()


def _write_mock_igm(script_path: Path, candidates_dir: Path, always_fail: bool = False) -> None:
    """Write a mock IGM CLI that produces a bad always-alert detector on
    attempt 1 (no --previous-verdict), and a good detector once --previous-verdict
    is passed (unless always_fail=True)."""
    code = f"""#!/usr/bin/env python3
import argparse, json, sys
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("finding_id")
parser.add_argument("--provider", default=None)
parser.add_argument("--previous-verdict", default=None)
args = parser.parse_args()

cands_dir = Path({str(candidates_dir)!r})
always_fail = {always_fail!r}

if always_fail or not args.previous_verdict:
    cid = "CAND-MOCK-BAD"
    src = 'print("ALERT: degenerate always alert")\\n'
else:
    # Verify the previous verdict actually contains structured failure_summary
    prev = json.loads(Path(args.previous_verdict).read_text())
    assert prev["verdict"] == "rejected"
    assert len(prev.get("failure_summary", [])) >= 1
    cid = "CAND-MOCK-GOOD"
    src = {CAND001_SOURCE!r}

out_dir = cands_dir / cid
out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / "detect.py").write_text(src)
meta = {{
    "id": cid,
    "finding_id": args.finding_id,
    "target_tool": "lab/tools/baseline-ssh-detector/detect.py",
    "diff_or_new_artifact": f"candidates/{{cid}}/detect.py",
}}
(out_dir / "candidate.json").write_text(json.dumps(meta, indent=2))
print(f"Wrote candidate: {{out_dir}}")
print(json.dumps(meta, indent=2))
"""
    script_path.write_text(code)


@pytest.mark.docker
class TestOrchestratorFeedbackLoop(unittest.TestCase):
    def test_rejection_feeds_back_to_igm_then_holds_at_human_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cands = t / "candidates"
            approvals = t / "approvals"
            state_path = t / "state.json"
            mock_igm = t / "mock_igm.py"
            cands.mkdir()
            approvals.mkdir()

            (cands / "FINDING-TEST-001.md").write_text("# Finding: Test\n**Type:** false_negative\n")
            _write_mock_igm(mock_igm, cands, always_fail=False)

            kwargs = dict(
                generator="llm",
                max_attempts=3,
                state_path=state_path,
                candidates_dir=cands,
                approvals_dir=approvals,
                igm_script=mock_igm,
                post_deploy_verify=False,
            )

            # Pass 1: new -> igm_done (attempt 1, bad candidate)
            s1 = run_cycle.run_cycle(**kwargs)
            job = s1["jobs"]["FINDING-TEST-001"]
            self.assertEqual(job["status"], "igm_done")
            self.assertEqual(job["attempts"], 1)
            self.assertEqual(job["candidate_id"], "CAND-MOCK-BAD")

            # Pass 2: igm_done -> IEM rejects bad candidate -> retry_igm (attempts 1 < 3)
            s2 = run_cycle.run_cycle(**kwargs)
            job = s2["jobs"]["FINDING-TEST-001"]
            self.assertEqual(job["status"], "retry_igm")
            self.assertEqual(job["verdict"], "rejected")
            self.assertIsNotNone(job["last_verdict_path"])

            # Pass 3: retry_igm -> IGM receives --previous-verdict -> emits good candidate
            s3 = run_cycle.run_cycle(**kwargs)
            job = s3["jobs"]["FINDING-TEST-001"]
            self.assertEqual(job["status"], "igm_done")
            self.assertEqual(job["attempts"], 2)
            self.assertEqual(job["candidate_id"], "CAND-MOCK-GOOD")

            # Pass 4: igm_done -> IEM approves -> awaiting_approval
            s4 = run_cycle.run_cycle(**kwargs)
            job = s4["jobs"]["FINDING-TEST-001"]
            self.assertEqual(job["status"], "awaiting_approval")
            self.assertEqual(job["verdict"], "approved_for_human_review")

            # Pass 5: MUST hold at awaiting_approval without human sign-off
            s5 = run_cycle.run_cycle(**kwargs)
            self.assertEqual(s5["jobs"]["FINDING-TEST-001"]["status"], "awaiting_approval")

    def test_exhausted_retries_become_terminal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cands = t / "candidates"
            approvals = t / "approvals"
            state_path = t / "state.json"
            mock_igm = t / "mock_igm.py"
            cands.mkdir()
            approvals.mkdir()

            (cands / "FINDING-TEST-002.md").write_text("# Finding: Test 2\n")
            _write_mock_igm(mock_igm, cands, always_fail=True)

            kwargs = dict(
                generator="llm",
                max_attempts=2,
                state_path=state_path,
                candidates_dir=cands,
                approvals_dir=approvals,
                igm_script=mock_igm,
                post_deploy_verify=False,
            )

            # Attempt 1: new -> igm_done -> retry_igm
            run_cycle.run_cycle(**kwargs)
            s2 = run_cycle.run_cycle(**kwargs)
            self.assertEqual(s2["jobs"]["FINDING-TEST-002"]["status"], "retry_igm")

            # Attempt 2: retry_igm -> igm_done -> terminal rejected (2/2 exhausted)
            run_cycle.run_cycle(**kwargs)
            s4 = run_cycle.run_cycle(**kwargs)
            job = s4["jobs"]["FINDING-TEST-002"]
            self.assertEqual(job["status"], "rejected")
            self.assertEqual(job["attempts"], 2)


if __name__ == "__main__":
    unittest.main()
