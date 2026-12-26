#!/usr/bin/env python3
"""Frugal Prober — Proactive loophole discovery runner (V1).

Actively executes authorized adversarial and benign probes against Frugal's
live defensive tools, detects blind spots (false negatives) and false alarms
(false positives), writes structured scan results under prober/results/, and
automatically emits deduplicated FINDING-*.md records under candidates/ for
IGM and the orchestrator.

Separation of duties:
- Reads: prober/probes/, prober/fixtures/, and live tool stdout/exit codes.
- Writes: prober/results/ and candidates/FINDING-*.md only.
- Never modifies live tools, benchmarks, verdicts, or approvals.

Usage:
  python3 prober/run_probes.py
  python3 prober/run_probes.py --no-emit
  python3 prober/run_probes.py --target lab/tools/baseline-ssh-detector/detect.py
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import config  # noqa: E402

PROBER_DIR = Path(__file__).resolve().parent
DEFAULT_PROBES_DIR = PROBER_DIR / "probes"
DEFAULT_RESULTS_DIR = config.PROBER_RESULTS_DIR
DEFAULT_CANDIDATES_DIR = config.CANDIDATES_DIR


def resolve_defense_target(probe: dict, root: Path = ROOT, override_target: Path | None = None) -> tuple[Path, str]:
    """Resolve which detector binary to probe.

    Per ADR-008, deploy_actor writes approved changes to a gitignored sibling
    `live.py` alongside the pristine reference tool. The prober therefore
    probes `live.py` when present, falling back to the pristine reference tool
    if no deployment has occurred yet.
    """
    if override_target is not None:
        return override_target.resolve(), "override"

    reference = (root / probe["target_tool"]).resolve()
    live = reference.with_name("live.py")
    if live.exists():
        return live, "live"
    return reference, "reference"


def load_probes(probes_dir: Path, mode: str = "log_replay", target_tool_filter: str | None = None) -> list[dict]:
    probes = []
    for path in sorted(probes_dir.glob("PROBE-*.json")):
        data = json.loads(path.read_text())
        if data.get("mode", "log_replay") != mode:
            continue
        if target_tool_filter and data.get("target_tool") != target_tool_filter:
            continue
        data["_probe_file"] = str(path)
        probes.append(data)
    return probes


def classify_outcome(expected_alert: bool, alerted: bool, returncode: int) -> tuple[str, bool, str | None]:
    """Return (status_label, is_loophole, finding_type)."""
    if returncode != 0:
        return "ERROR", True, "tool_error"
    if expected_alert and alerted:
        return "PASS (TP)", False, None
    if not expected_alert and not alerted:
        return "PASS (TN)", False, None
    if expected_alert and not alerted:
        return "LOOPHOLE (FN)", True, "false_negative"
    return "LOOPHOLE (FP)", True, "false_positive"


def run_single_probe(
    probe: dict,
    prober_root: Path = PROBER_DIR,
    repo_root: Path = ROOT,
    override_target: Path | None = None,
    timeout_seconds: int = 30,
) -> dict:
    target_path, target_kind = resolve_defense_target(probe, root=repo_root, override_target=override_target)
    fixture_path = (prober_root / probe["fixture_log"]).resolve()
    threshold = str(probe.get("threshold", 5))

    start = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, str(target_path), str(fixture_path), threshold],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        stdout = proc.stdout
        stderr = proc.stderr
        returncode = proc.returncode
    except subprocess.TimeoutExpired as exc:
        stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        stderr = f"Probe timed out after {timeout_seconds}s"
        returncode = -1
    except OSError as exc:
        stdout = ""
        stderr = f"Failed to execute target {target_path}: {exc}"
        returncode = -1

    elapsed_ms = int((time.time() - start) * 1000)
    alerted = "ALERT:" in stdout
    expected_alert = bool(probe["expected_alert"])
    status, is_loophole, finding_type = classify_outcome(expected_alert, alerted, returncode)

    try:
        rel_target = str(target_path.relative_to(repo_root))
    except ValueError:
        rel_target = str(target_path)

    return {
        "probe_id": probe["id"],
        "title": probe["title"],
        "mitre_attack": probe.get("mitre_attack"),
        "category": probe.get("category", "evasion"),
        "severity": probe.get("severity", "medium"),
        "description": probe.get("description", ""),
        "target_tool": probe["target_tool"],
        "resolved_target": rel_target,
        "target_kind": target_kind,
        "fixture_log": probe["fixture_log"],
        "threshold": int(threshold),
        "expected_alert": expected_alert,
        "actual_alert": alerted,
        "returncode": returncode,
        "exec_time_ms": elapsed_ms,
        "status": status,
        "is_loophole": is_loophole,
        "finding_type": finding_type,
        "stdout": stdout.strip(),
        "stderr": stderr.strip(),
    }


def finding_already_exists(probe_id: str, candidates_dir: Path) -> Path | None:
    """Check whether a finding for this probe_id is already present in candidates/."""
    direct = candidates_dir / f"FINDING-{probe_id}.md"
    if direct.exists():
        return direct

    marker = f"**Probe ID:** `{probe_id}`"
    for existing in sorted(candidates_dir.glob("FINDING-*.md")):
        try:
            if marker in existing.read_text():
                return existing
        except OSError:
            continue
    return None


def render_finding_markdown(result: dict, scanned_at: str) -> str:
    finding_type = result["finding_type"] or "false_negative"
    mitre = result["mitre_attack"] or "N/A (benign control)"
    expected_str = "ALERT expected" if result["expected_alert"] else "NO ALERT expected (benign traffic)"
    actual_str = "ALERT fired" if result["actual_alert"] else "No alert fired"

    stderr_block = ""
    if result["stderr"]:
        stderr_block = f"\nDetector stderr:\n```\n{result['stderr']}\n```\n"

    return (
        f"# Finding ({result['probe_id']}): {result['title']}\n\n"
        f"**Status:** Open (auto-discovered by Frugal Prober)\n"
        f"**Source tool:** `{result['target_tool']}`\n"
        f"**Probed binary:** `{result['resolved_target']}` ({result['target_kind']})\n"
        f"**Type:** {finding_type}\n"
        f"**Severity:** {result['severity']}\n"
        f"**MITRE ATT&CK:** {mitre}\n"
        f"**Probe ID:** `{result['probe_id']}`\n"
        f"**Produced by:** `prober/run_probes.py`, run {scanned_at}\n\n"
        f"## Summary\n\n"
        f"{result['description']}\n\n"
        f"- **Expected:** {expected_str}\n"
        f"- **Observed:** {actual_str} (exit code {result['returncode']})\n\n"
        f"## Evidence\n\n"
        f"Fixture: `prober/{result['fixture_log']}` (threshold={result['threshold']})\n\n"
        f"Detector stdout:\n"
        f"```\n{result['stdout'] or '(empty)'}\n```\n"
        f"{stderr_block}\n"
        f"## Expected improvement (for IGM)\n\n"
        f"Close the `{finding_type}` gap demonstrated by `{result['probe_id']}` without "
        f"regressing on existing protected benchmarks or triggering false positives on "
        f"benign SSH traffic.\n\n"
        f"## Reproduction\n\n"
        f"```bash\n"
        f"python3 {result['resolved_target']} prober/{result['fixture_log']} {result['threshold']}\n"
        f"```\n"
    )


def emit_finding_if_needed(result: dict, candidates_dir: Path, scanned_at: str, emit: bool) -> tuple[str | None, str | None]:
    """Emit a FINDING-*.md file for a loophole, with deduplication.

    Returns (finding_action, finding_path_str).
    """
    if not result["is_loophole"]:
        return None, None
    if not emit:
        return "skipped_no_emit", None

    candidates_dir.mkdir(parents=True, exist_ok=True)
    existing = finding_already_exists(result["probe_id"], candidates_dir)
    if existing is not None:
        return "already_open", str(existing)

    out_path = candidates_dir / f"FINDING-{result['probe_id']}.md"
    out_path.write_text(render_finding_markdown(result, scanned_at))
    return "emitted", str(out_path)


def run_all_probes(
    probes_dir: Path = DEFAULT_PROBES_DIR,
    results_dir: Path = DEFAULT_RESULTS_DIR,
    candidates_dir: Path = DEFAULT_CANDIDATES_DIR,
    prober_root: Path = PROBER_DIR,
    repo_root: Path = ROOT,
    override_target: Path | None = None,
    target_tool_filter: str | None = None,
    emit_findings: bool = True,
    mode: str = "log_replay",
) -> dict:
    scanned_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    scan_stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())

    probes = load_probes(probes_dir, mode=mode, target_tool_filter=target_tool_filter)
    results = []
    for probe in probes:
        res = run_single_probe(
            probe,
            prober_root=prober_root,
            repo_root=repo_root,
            override_target=override_target,
        )
        action, finding_path = emit_finding_if_needed(res, candidates_dir, scanned_at, emit_findings)
        res["finding_action"] = action
        res["finding_path"] = finding_path
        results.append(res)

    attack_probes = [r for r in results if r["expected_alert"]]
    benign_probes = [r for r in results if not r["expected_alert"]]
    attacks_caught = sum(1 for r in attack_probes if r["actual_alert"] and r["returncode"] == 0)
    false_positives = sum(1 for r in benign_probes if r["actual_alert"] or r["returncode"] != 0)
    loopholes = [r for r in results if r["is_loophole"]]

    scan_record = {
        "scan_id": f"SCAN-{scan_stamp}",
        "scanned_at": scanned_at,
        "mode": mode,
        "summary": {
            "total_probes": len(results),
            "attacks_total": len(attack_probes),
            "attacks_caught": attacks_caught,
            "benign_total": len(benign_probes),
            "false_positives": false_positives,
            "loopholes_found": len(loopholes),
            "findings_emitted": sum(1 for r in results if r["finding_action"] == "emitted"),
            "findings_already_open": sum(1 for r in results if r["finding_action"] == "already_open"),
        },
        "results": results,
    }

    results_dir.mkdir(parents=True, exist_ok=True)
    scan_file = results_dir / f"scan-{scan_stamp}.json"
    latest_file = results_dir / "latest.json"
    payload = json.dumps(scan_record, indent=2) + "\n"
    scan_file.write_text(payload)
    latest_file.write_text(payload)

    return scan_record


def print_scan_summary(scan: dict) -> None:
    s = scan["summary"]
    print(f"=== Frugal Prober Scan ({scan['scan_id']}) ===")
    print(f"Scanned at : {scan['scanned_at']}  |  Mode: {scan['mode']}")
    print(
        f"Coverage   : {s['attacks_caught']}/{s['attacks_total']} attacks caught  |  "
        f"False positives: {s['false_positives']}/{s['benign_total']}  |  "
        f"Loopholes: {s['loopholes_found']}"
    )
    print()
    for r in scan["results"]:
        tag = f"[{r['status']}]"
        mitre = r["mitre_attack"] or "-"
        finding_note = ""
        if r["finding_action"] == "emitted":
            finding_note = f" -> EMITTED {Path(r['finding_path']).name}"
        elif r["finding_action"] == "already_open":
            finding_note = f" -> (open: {Path(r['finding_path']).name})"
        print(f"  {tag:<16} {r['probe_id']:<34} ({mitre:<9}) [{r['target_kind']}] {r['title']}{finding_note}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Frugal proactive loophole probes.")
    parser.add_argument("--target", type=Path, default=None, help="Override detector script path.")
    parser.add_argument("--tool", default=None, help="Only run probes targeting this repo-relative tool path.")
    parser.add_argument("--no-emit", action="store_true", help="Run probes without emitting FINDING-*.md files.")
    parser.add_argument("--live-lab", action="store_true", help="Run live_lab mode probes (Phase 5).")
    parser.add_argument("--json", action="store_true", help="Print full scan JSON instead of summary.")
    args = parser.parse_args(argv)

    mode = "live_lab" if args.live_lab else "log_replay"
    if args.live_lab:
        print("Note: live_lab adapters (Wazuh/Suricata) are scheduled for Phase 5; running any live_lab probes present.")

    scan = run_all_probes(
        override_target=args.target,
        target_tool_filter=args.tool,
        emit_findings=not args.no_emit,
        mode=mode,
    )

    if args.json:
        print(json.dumps(scan, indent=2))
    else:
        print_scan_summary(scan)

    return 0


if __name__ == "__main__":
    sys.exit(main())
