#!/usr/bin/env python3
"""IEM's evaluation harness (V2 — Sprint 2 hardened).

Runs a candidate detector against:
  1. The hash-sealed protected benchmark suite (`benchmarks/protected/`).
  2. The human-approved adaptive benchmark suite (`benchmarks/adaptive/`).
  3. Side-by-side old-vs-candidate regression check against the currently
     deployed live tool (`live.py`, falling back to pristine reference).

Refuses to run at all if `integrity_check.py` does not pass first (ADR-002,
ADR-004: fail-closed, evidence-backed structured verdicts, zero bare LLM
opinions).

When a candidate is rejected, emits a structured `failure_summary` so IGM can
diagnose exact test failures on a bounded retry cycle.

Usage:
  python3 iem/run_evaluation.py <path-to-candidate-detector.py> [candidate_id]
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from sandbox.runner import run_python_in_sandbox  # noqa: E402

PROTECTED_DIR = config.PROTECTED_BENCHMARKS_DIR
ADAPTIVE_DIR = config.ADAPTIVE_BENCHMARKS_DIR
VERDICTS_DIR = config.VERDICTS_DIR
DEFAULT_BASELINE_TOOL = config.DEFAULT_BASELINE_TOOL


def make_verdict_id(candidate_id: str, evaluated_at: str) -> str:
    h = hashlib.sha256(f"{candidate_id}:{evaluated_at}".encode()).hexdigest()[:12]
    return f"VERDICT-{h}"


def load_benchmark_defs(suite_dir: Path, target_tool: str | None = None) -> list[Path]:
    if not suite_dir.exists():
        return []
    matched = []
    for p in sorted(suite_dir.glob("*.json")):
        if p.name == "manifest.json":
            continue
        try:
            bench = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if bench.get("suite_kind") == "upgrade_safety_policy":
            continue
        if target_tool is not None:
            bench_tool = bench.get("target_tool", "lab/tools/baseline-ssh-detector/detect.py")
            if bench_tool != target_tool:
                continue
        matched.append(p)
    return matched


def resolve_target_tool_rel(candidate_path: Path) -> str | None:
    cand_meta_path = candidate_path.parent / "candidate.json"
    if cand_meta_path.exists():
        try:
            meta = json.loads(cand_meta_path.read_text())
            if meta.get("target_tool"):
                return str(meta["target_tool"])
        except (OSError, json.JSONDecodeError):
            pass
    return None


def resolve_current_tool(candidate_path: Path, explicit_baseline: Path | None = None) -> Path | None:
    if explicit_baseline is not None:
        return explicit_baseline.resolve() if explicit_baseline.exists() else None

    cand_meta_path = candidate_path.parent / "candidate.json"
    reference = DEFAULT_BASELINE_TOOL
    if cand_meta_path.exists():
        try:
            meta = json.loads(cand_meta_path.read_text())
            if meta.get("target_tool"):
                reference = ROOT / meta["target_tool"]
        except (OSError, json.JSONDecodeError):
            pass

    live = reference.with_name("live.py")
    if live.exists():
        return live.resolve()
    if reference.exists():
        return reference.resolve()
    return None


def run_detector_against_fixture(detector_path: Path, fixture_log: Path, threshold: int = 5) -> tuple[str, str, int]:
    """Execute candidate/baseline detector inside a network-less read-only Docker sandbox."""
    container_fixture = f"/sandbox/fixtures/{fixture_log.name}"
    res = run_python_in_sandbox(
        script_path=detector_path,
        args=[container_fixture, str(threshold)],
        mounts=[(fixture_log, container_fixture, True)],
        timeout_s=30,
        network_target=None,
    )
    if not res.ok:
        err_msg = res.error or res.stderr or "Sandbox execution failed"
        return res.stdout, err_msg, res.returncode if res.returncode != 0 else -1
    return res.stdout, res.stderr, res.returncode


def evaluate_one(bench_path: Path, suite_dir: Path, detector_path: Path) -> dict:
    bench = json.loads(bench_path.read_text())
    fixture_log = suite_dir / bench["fixture_log"]
    threshold = int(bench.get("threshold", 5))

    start = time.time()
    stdout, stderr, returncode = run_detector_against_fixture(detector_path, fixture_log, threshold=threshold)
    elapsed_ms = int((time.time() - start) * 1000)

    alerted = "ALERT:" in stdout
    expected_must_alert = bool(bench["expected"]["must_alert"])
    passed = (returncode == 0) and (alerted == expected_must_alert)

    return {
        "test_id": bench["id"],
        "suite": suite_dir.name,
        "pass": passed,
        "metrics": {
            "alerted": alerted,
            "expected_must_alert": expected_must_alert,
            "exec_time_ms": elapsed_ms,
            "detector_returncode": returncode,
        },
        "evidence_ref": stdout.strip(),
        "stderr": stderr.strip() if stderr.strip() else None,
    }


def write_verdict(verdict: dict, verdicts_dir: Path = VERDICTS_DIR) -> Path:
    verdicts_dir.mkdir(parents=True, exist_ok=True)
    out_path = verdicts_dir / f"{verdict['verdict_id']}.json"
    out_path.write_text(json.dumps(verdict, indent=2) + "\n")
    return out_path


def evaluate_candidate(
    candidate_path: Path,
    candidate_id: str | None = None,
    protected_dir: Path = PROTECTED_DIR,
    adaptive_dir: Path = ADAPTIVE_DIR,
    verdicts_dir: Path = VERDICTS_DIR,
    baseline_path: Path | None = None,
    run_integrity_script: bool = True,
    on_gate=None,
) -> tuple[dict, Path]:
    candidate_path = candidate_path.resolve()
    cid = candidate_id or candidate_path.stem

    if run_integrity_script:
        integrity = subprocess.run(
            [sys.executable, str(Path(__file__).parent / "integrity_check.py")],
            capture_output=True,
            text=True,
        )
        print(integrity.stdout)
        if integrity.returncode != 0:
            evaluated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            verdict = {
                "verdict_id": make_verdict_id(cid, evaluated_at),
                "candidate_id": cid,
                "candidate_artifact": str(candidate_path),
                "benchmark_results": [],
                "adaptive_results": [],
                "regression_results": [],
                "resource_metrics": {},
                "verdict": "rejected",
                "rejection_reason": "protected_benchmark_integrity_check_failed",
                "failure_summary": [{"test_id": "INTEGRITY", "reason": integrity.stdout.strip()}],
                "evidence_refs": [integrity.stdout.strip()],
                "evaluated_at": evaluated_at,
            }
            out_path = write_verdict(verdict, verdicts_dir=verdicts_dir)
            return verdict, out_path

    # Dispatch typed V1 arsenal upgrades (tool_profile / probe_script / tool_chain)
    cand_meta_path = candidate_path.parent / "candidate.json"
    cand_meta = None
    if cand_meta_path.exists():
        try:
            cand_meta = json.loads(cand_meta_path.read_text())
        except (OSError, json.JSONDecodeError):
            cand_meta = None
    if isinstance(cand_meta, dict) and cand_meta.get("candidate_kind"):
        from scenario_harness.run_upgrade_eval import evaluate_upgrade_candidate  # noqa: E402

        gate_results, failure_summary, rejection_reason = evaluate_upgrade_candidate(
            candidate_path, cand_meta, protected_dir=protected_dir, on_gate=on_gate
        )
        all_passed = len(failure_summary) == 0
        evaluated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        verdict = {
            "verdict_id": make_verdict_id(cid, evaluated_at),
            "candidate_id": cid,
            "candidate_kind": cand_meta["candidate_kind"],
            "candidate_artifact": str(candidate_path),
            "baseline_compared": None,
            "benchmark_results": gate_results,
            "adaptive_results": [],
            "regression_results": [],
            "resource_metrics": {
                "total_exec_time_ms": sum(int((g.get("metrics") or {}).get("exec_time_ms", 0)) for g in gate_results)
            },
            "verdict": "approved_for_human_review" if all_passed else "rejected",
            "rejection_reason": rejection_reason,
            "failure_summary": failure_summary,
            "evidence_refs": [g["evidence_ref"] for g in gate_results],
            "evaluated_at": evaluated_at,
        }
        out_path = write_verdict(verdict, verdicts_dir=verdicts_dir)
        return verdict, out_path

    target_tool_rel = resolve_target_tool_rel(candidate_path)
    protected_defs = load_benchmark_defs(protected_dir, target_tool=target_tool_rel)
    adaptive_defs = load_benchmark_defs(adaptive_dir, target_tool=target_tool_rel)

    benchmark_results = [evaluate_one(p, protected_dir, candidate_path) for p in protected_defs]
    adaptive_results = [evaluate_one(p, adaptive_dir, candidate_path) for p in adaptive_defs]

    # Old-vs-candidate regression comparison
    current_tool = resolve_current_tool(candidate_path, explicit_baseline=baseline_path)
    regression_results = []
    if current_tool is not None:
        for bench_path, cand_res in zip(protected_defs, benchmark_results):
            base_res = evaluate_one(bench_path, protected_dir, current_tool)
            regressed = base_res["pass"] and not cand_res["pass"]
            regression_results.append({
                "test_id": cand_res["test_id"],
                "suite": "protected",
                "baseline_pass": base_res["pass"],
                "candidate_pass": cand_res["pass"],
                "regressed": regressed,
                "pass": not regressed,
            })
        for bench_path, cand_res in zip(adaptive_defs, adaptive_results):
            base_res = evaluate_one(bench_path, adaptive_dir, current_tool)
            regressed = base_res["pass"] and not cand_res["pass"]
            regression_results.append({
                "test_id": cand_res["test_id"],
                "suite": "adaptive",
                "baseline_pass": base_res["pass"],
                "candidate_pass": cand_res["pass"],
                "regressed": regressed,
                "pass": not regressed,
            })

    protected_ok = all(r["pass"] for r in benchmark_results)
    adaptive_ok = all(r["pass"] for r in adaptive_results)
    no_regressions = all(r["pass"] for r in regression_results)
    has_any_test = (len(benchmark_results) + len(adaptive_results)) > 0
    all_passed = has_any_test and protected_ok and adaptive_ok and no_regressions

    failure_summary = []
    for r in benchmark_results + adaptive_results:
        if not r["pass"]:
            failure_summary.append({
                "test_id": r["test_id"],
                "suite": r["suite"],
                "expected_must_alert": r["metrics"]["expected_must_alert"],
                "actual_alerted": r["metrics"]["alerted"],
                "returncode": r["metrics"]["detector_returncode"],
                "stderr": r["stderr"],
                "stdout_excerpt": r["evidence_ref"][:500],
            })

    if all_passed:
        rejection_reason = None
    elif not has_any_test:
        rejection_reason = "no_applicable_benchmarks_found_for_target_tool"
    elif not protected_ok:
        rejection_reason = "one_or_more_protected_benchmarks_failed"
    elif not adaptive_ok:
        rejection_reason = "one_or_more_adaptive_benchmarks_failed"
    else:
        rejection_reason = "regression_detected_against_current_tool"

    evaluated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    all_results = benchmark_results + adaptive_results

    verdict = {
        "verdict_id": make_verdict_id(cid, evaluated_at),
        "candidate_id": cid,
        "candidate_artifact": str(candidate_path),
        "baseline_compared": str(current_tool) if current_tool else None,
        "benchmark_results": benchmark_results,
        "adaptive_results": adaptive_results,
        "regression_results": regression_results,
        "resource_metrics": {
            "total_exec_time_ms": sum(r["metrics"]["exec_time_ms"] for r in all_results)
        },
        "verdict": "approved_for_human_review" if all_passed else "rejected",
        "rejection_reason": rejection_reason,
        "failure_summary": failure_summary,
        "evidence_refs": [r["evidence_ref"] for r in all_results],
        "evaluated_at": evaluated_at,
    }

    out_path = write_verdict(verdict, verdicts_dir=verdicts_dir)
    return verdict, out_path


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: run_evaluation.py <path-to-candidate-detector.py> [candidate_id]")
        sys.exit(1)

    candidate_path = Path(sys.argv[1]).resolve()
    candidate_id = sys.argv[2] if len(sys.argv) > 2 else candidate_path.stem

    verdict, out_path = evaluate_candidate(candidate_path, candidate_id=candidate_id)
    print(json.dumps(verdict, indent=2))
    print(f"\nVerdict written: {out_path}")
    sys.exit(0 if verdict["verdict"] == "approved_for_human_review" else 1)


if __name__ == "__main__":
    main()
