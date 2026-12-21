#!/usr/bin/env python3
"""Orchestrator — Recursive self-learning job-loop driver (V2).

Drives the full Frugal cycle by shelling out to each isolated actor's own
script:
  1. (Optional `--probe`) Prober actively hunts for loopholes and emits
     deduplicated `FINDING-*.md` files.
  2. IGM generates a candidate fix (LLM-backed via `claude`/`codex`/`agy`/
     `anthropic_api`, or deterministic).
  3. IEM independently evaluates the candidate against protected + adaptive
     benchmarks and old-vs-candidate regression checks.
  4. Rejection feedback loop: if IEM rejects and `attempts < max_attempts`,
     the job transitions to `retry_igm` and passes the rejected verdict's
     `failure_summary` back to IGM on the next pass.
  5. Human approval gate: the orchestrator NEVER approves anything itself.
     It holds at `awaiting_approval` until a human writes the approval record
     out of band via `deploy_actor/human_approval.py`.
  6. Deploy + post-deploy verification: once approved, `deploy_actor/deploy.py`
     updates `live.py`, then the prober + reporter re-run to confirm the
     loophole is closed.

Usage:
  python3 orchestrator/run_cycle.py
  python3 orchestrator/run_cycle.py --probe --generator llm --provider claude
  python3 orchestrator/run_cycle.py --generator deterministic
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import state as state_mod  # noqa: E402

CANDIDATES_DIR = ROOT / "candidates"
APPROVALS_DIR = ROOT / "deploy_actor" / "approvals"
DEFAULT_MAX_ATTEMPTS = 3


def discover_findings(candidates_dir: Path = CANDIDATES_DIR) -> list[str]:
    if not candidates_dir.exists():
        return []
    findings = [p.stem for p in candidates_dir.glob("FINDING-*.md")]
    upgrades = [p.stem for p in candidates_dir.glob("UPGRADE_REQUEST-*.json")]
    return sorted(findings + upgrades)


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)


def _select_igm_script(generator: str, finding_id: str) -> Path:
    if finding_id.startswith("UPGRADE_REQUEST-"):
        return ROOT / "igm" / "generate_upgrade.py"
    if generator == "deterministic":
        return ROOT / "igm" / "generate_candidate.py"
    return ROOT / "igm" / "generate_candidate_llm.py"


def _resolve_candidate_artifact(candidates_dir: Path, candidate_id: str) -> Path:
    meta_path = candidates_dir / candidate_id / "candidate.json"
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text())
            rel = meta.get("diff_or_new_artifact")
            if rel:
                p = Path(rel)
                if not p.is_absolute():
                    cand_direct = candidates_dir / candidate_id / Path(rel).name
                    if cand_direct.exists():
                        return cand_direct
                    return ROOT / rel
                return p
        except (OSError, json.JSONDecodeError):
            pass
    return candidates_dir / candidate_id / "detect.py"


def advance_job(
    job: dict,
    *,
    generator: str = "llm",
    provider: str | None = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    candidates_dir: Path = CANDIDATES_DIR,
    approvals_dir: Path = APPROVALS_DIR,
    igm_script: Path | None = None,
    iem_script: Path | None = None,
    deploy_script: Path | None = None,
    prober_script: Path | None = None,
    reporter_script: Path | None = None,
    post_deploy_verify: bool = True,
) -> dict:
    finding_id = job["finding_id"]
    status = job["status"]
    igm_bin = igm_script or _select_igm_script(generator, finding_id)
    iem_bin = iem_script or (ROOT / "iem" / "run_evaluation.py")
    deploy_bin = deploy_script or (ROOT / "deploy_actor" / "deploy.py")

    if status in ("new", "retry_igm"):
        attempt = int(job.get("attempts", 0)) + 1
        print(f"[{finding_id}] {status} -> running IGM (attempt {attempt}/{max_attempts})")
        cmd = [sys.executable, str(igm_bin), finding_id]
        if finding_id.startswith("UPGRADE_REQUEST-") and igm_script is None:
            if generator == "deterministic":
                cmd.append("--deterministic")
            elif provider:
                cmd.extend(["--provider", provider])
            if job.get("last_verdict_path"):
                cmd.extend(["--previous-verdict", str(job["last_verdict_path"])])
        elif generator != "deterministic" or igm_script is not None:
            if provider:
                cmd.extend(["--provider", provider])
            if job.get("last_verdict_path"):
                cmd.extend(["--previous-verdict", str(job["last_verdict_path"])])

        result = run(cmd)
        if result.returncode != 0:
            print(result.stdout, result.stderr)
            job["attempts"] = attempt
            job["status"] = "igm_failed"
            job["error"] = (result.stdout + result.stderr).strip()
            return job

        try:
            candidate_json = json.loads("\n".join(result.stdout.splitlines()[1:]))
        except (json.JSONDecodeError, IndexError) as exc:
            job["attempts"] = attempt
            job["status"] = "igm_failed"
            job["error"] = f"Could not parse IGM candidate metadata: {exc}\n{result.stdout}"
            return job

        job["attempts"] = attempt
        job["candidate_id"] = candidate_json["id"]
        job["error"] = None
        job["status"] = "igm_done"
        return job

    if status == "igm_done":
        candidate_path = _resolve_candidate_artifact(candidates_dir, job["candidate_id"])
        print(f"[{finding_id}] igm_done -> running IEM against {candidate_path}")
        result = run([sys.executable, str(iem_bin), str(candidate_path), job["candidate_id"]])

        verdict_line = [line for line in result.stdout.splitlines() if line.startswith("Verdict written:")]
        if not verdict_line:
            job["status"] = "iem_failed"
            job["error"] = (result.stdout + result.stderr).strip()
            return job

        verdict_path = Path(verdict_line[0].split("Verdict written:", 1)[1].strip())
        verdict = json.loads(verdict_path.read_text())
        job["verdict_id"] = verdict["verdict_id"]
        job["verdict"] = verdict["verdict"]
        job["last_verdict_path"] = str(verdict_path)

        if verdict["verdict"] == "approved_for_human_review":
            job["status"] = "awaiting_approval"
        elif int(job.get("attempts", 0)) < max_attempts:
            print(
                f"[{finding_id}] IEM rejected ({verdict.get('rejection_reason')}); "
                f"scheduling retry_igm ({job['attempts']}/{max_attempts})"
            )
            job["status"] = "retry_igm"
        else:
            print(f"[{finding_id}] IEM rejected and max attempts ({max_attempts}) reached.")
            job["status"] = "rejected"
        return job

    if status == "awaiting_approval":
        approval_path = approvals_dir / f"{job['verdict_id']}.json"
        if not approval_path.exists():
            print(f"[{finding_id}] awaiting_approval -> no approval on file yet, holding")
            return job

        print(f"[{finding_id}] awaiting_approval -> approval found, deploying")
        result = run([sys.executable, str(deploy_bin), job["verdict_id"]])
        print(result.stdout)
        if result.returncode != 0:
            job["status"] = "deploy_blocked"
            job["error"] = (result.stdout + result.stderr).strip()
            return job

        deploy_line = [line for line in result.stdout.splitlines() if line.startswith("Ledger entry:")]
        job["deploy_id"] = deploy_line[0].split(":")[1].strip().split(" ")[0] if deploy_line else None
        job["status"] = "deployed"

        if post_deploy_verify:
            p_bin = prober_script or (ROOT / "prober" / "run_probes.py")
            r_bin = reporter_script or (ROOT / "reporter" / "loophole_report.py")
            if p_bin.exists():
                p_res = run([sys.executable, str(p_bin), "--no-emit"])
                job["post_deploy_probe_ok"] = p_res.returncode == 0
            if r_bin.exists():
                run([sys.executable, str(r_bin)])
        return job

    # Terminal states: deployed, rejected, igm_failed, iem_failed, deploy_blocked
    return job


def run_cycle(
    *,
    probe_first: bool = False,
    generator: str | None = None,
    provider: str | None = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    state_path: Path = state_mod.STATE_PATH,
    candidates_dir: Path = CANDIDATES_DIR,
    approvals_dir: Path = APPROVALS_DIR,
    igm_script: Path | None = None,
    iem_script: Path | None = None,
    deploy_script: Path | None = None,
    prober_script: Path | None = None,
    reporter_script: Path | None = None,
    post_deploy_verify: bool = True,
) -> dict:
    gen_mode = (generator or os.environ.get("FRUGAL_IGM_MODE") or "llm").strip().lower()

    if probe_first:
        p_bin = prober_script or (ROOT / "prober" / "run_probes.py")
        if p_bin.exists():
            print("== Running proactive loophole prober ==")
            p_res = run([sys.executable, str(p_bin)])
            if p_res.stdout:
                print(p_res.stdout.strip())

    state = state_mod.load(state_path=state_path)

    for finding_id in discover_findings(candidates_dir=candidates_dir):
        state_mod.get_job(state, finding_id)

    changed = False
    for finding_id, job in list(state["jobs"].items()):
        before = dict(job)
        after = advance_job(
            job,
            generator=gen_mode,
            provider=provider,
            max_attempts=max_attempts,
            candidates_dir=candidates_dir,
            approvals_dir=approvals_dir,
            igm_script=igm_script,
            iem_script=iem_script,
            deploy_script=deploy_script,
            prober_script=prober_script,
            reporter_script=reporter_script,
            post_deploy_verify=post_deploy_verify,
        )
        state["jobs"][finding_id] = after
        if after != before:
            changed = True

    if changed:
        state_mod.save(state, state_path=state_path)

    return state


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one Frugal orchestrator cycle.")
    parser.add_argument("--probe", action="store_true", help="Run prober/run_probes.py before advancing jobs.")
    parser.add_argument(
        "--generator",
        choices=("llm", "deterministic"),
        default=None,
        help="IGM generator mode (default: FRUGAL_IGM_MODE or llm).",
    )
    parser.add_argument(
        "--provider",
        default=None,
        help="LLM provider passed to IGM: auto|claude|codex|agy|anthropic_api",
    )
    parser.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS, help="Max IGM retry attempts per finding.")
    args = parser.parse_args(argv)

    final_state = run_cycle(
        probe_first=args.probe,
        generator=args.generator,
        provider=args.provider,
        max_attempts=args.max_attempts,
    )
    print(json.dumps(final_state, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
