#!/usr/bin/env python3
"""Frugal Reporter — Loophole Highlighting & Coverage Report (V1).

Aggregates live prober scan results, findings, IGM candidates, IEM verdicts,
human approvals, deploy ledger entries, and orchestrator state into a single
high-signal coverage & loophole summary (terminal + markdown + JSON).

Separation of duties:
- Reads: prober/results/, candidates/, iem/verdicts/, deploy_actor/, orchestrator/state.json.
- Writes: reports/loophole_summary.md and reports/loophole_summary.json only.
- Never modifies operational state, live tools, benchmarks, or approvals.

Usage:
  python3 reporter/loophole_report.py
  python3 reporter/loophole_report.py --json
  python3 reporter/loophole_report.py --no-write
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import config  # noqa: E402

DEFAULT_LATEST_SCAN = config.PROBER_RESULTS_DIR / "latest.json"
DEFAULT_CANDIDATES_DIR = config.CANDIDATES_DIR
DEFAULT_VERDICTS_DIR = config.VERDICTS_DIR
DEFAULT_APPROVALS_DIR = config.APPROVALS_DIR
DEFAULT_LEDGER_PATH = config.DEPLOY_LEDGER_FILE
DEFAULT_STATE_PATH = config.ORCHESTRATOR_STATE_FILE
DEFAULT_REPORTS_DIR = config.REPORTS_DIR


def _load_json_safe(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def _load_jsonl_safe(path: Path) -> list[dict]:
    if not path.exists():
        return []
    entries = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return entries


def _parse_finding_metadata(path: Path) -> dict:
    text = path.read_text()
    title = path.stem
    for line in text.splitlines():
        if line.startswith("# "):
            title = line[2:].strip()
            break

    def extract(label: str) -> str | None:
        m = re.search(rf"\*\*{re.escape(label)}:\*\*\s*`?([^`\n]+)`?", text)
        return m.group(1).strip() if m else None

    return {
        "finding_id": path.stem,
        "path": str(path),
        "title": title,
        "type": extract("Type") or "unknown",
        "severity": extract("Severity") or "medium",
        "source_tool": extract("Source tool") or "unknown",
        "probe_id": extract("Probe ID"),
    }


def _collect_candidates(candidates_dir: Path) -> list[dict]:
    if not candidates_dir.exists():
        return []
    out = []
    for meta_path in sorted(candidates_dir.glob("CAND-*/candidate.json")):
        data = _load_json_safe(meta_path)
        if data:
            out.append(data)
    return out


def _collect_verdicts(verdicts_dir: Path) -> list[dict]:
    if not verdicts_dir.exists():
        return []
    out = []
    for v_path in sorted(verdicts_dir.glob("VERDICT-*.json")):
        data = _load_json_safe(v_path)
        if data:
            out.append(data)
    out.sort(key=lambda v: v.get("evaluated_at", ""))
    return out


def _collect_approvals(approvals_dir: Path) -> dict[str, dict]:
    if not approvals_dir.exists():
        return {}
    out = {}
    for a_path in sorted(approvals_dir.glob("VERDICT-*.json")):
        data = _load_json_safe(a_path)
        if data and data.get("verdict_id"):
            out[data["verdict_id"]] = data
    return out


def _probe_display_status(probe_result: dict) -> str:
    status = probe_result.get("status", "")
    if status == "LOOPHOLE (FN)":
        return "LOOPHOLE - FN"
    if status == "LOOPHOLE (FP)":
        return "LOOPHOLE - FP"
    if status.startswith("PASS"):
        return "COVERED"
    return status or "UNKNOWN"


def build_report(
    latest_scan_path: Path = DEFAULT_LATEST_SCAN,
    candidates_dir: Path = DEFAULT_CANDIDATES_DIR,
    verdicts_dir: Path = DEFAULT_VERDICTS_DIR,
    approvals_dir: Path = DEFAULT_APPROVALS_DIR,
    ledger_path: Path = DEFAULT_LEDGER_PATH,
    state_path: Path = DEFAULT_STATE_PATH,
) -> dict:
    generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    scan = _load_json_safe(latest_scan_path)
    candidates = _collect_candidates(candidates_dir)
    verdicts = _collect_verdicts(verdicts_dir)
    approvals = _collect_approvals(approvals_dir)
    ledger = _load_jsonl_safe(ledger_path)
    orch_state = _load_json_safe(state_path) or {"jobs": {}}

    # Index candidates by finding_id, verdicts by candidate_id, deploys by verdict_id
    cands_by_finding: dict[str, list[dict]] = {}
    for c in candidates:
        fid = c.get("finding_id")
        if fid:
            cands_by_finding.setdefault(fid, []).append(c)

    verdicts_by_cand: dict[str, list[dict]] = {}
    for v in verdicts:
        cid = v.get("candidate_id")
        if cid:
            verdicts_by_cand.setdefault(cid, []).append(v)

    deploys_by_verdict: dict[str, list[dict]] = {}
    for entry in ledger:
        vid = entry.get("verdict_id")
        if vid:
            deploys_by_verdict.setdefault(vid, []).append(entry)

    # Correlate all findings
    findings_summary = []
    if candidates_dir.exists():
        for f_path in sorted(candidates_dir.glob("FINDING-*.md")):
            fmeta = _parse_finding_metadata(f_path)
            fid = fmeta["finding_id"]
            linked_cands = cands_by_finding.get(fid, [])
            linked_cands.sort(key=lambda c: c.get("created_at", ""))
            latest_cand = linked_cands[-1] if linked_cands else None

            latest_verdict = None
            if latest_cand:
                c_verdicts = verdicts_by_cand.get(latest_cand["id"], [])
                if c_verdicts:
                    latest_verdict = c_verdicts[-1]

            verdict_id = latest_verdict["verdict_id"] if latest_verdict else None
            approval = approvals.get(verdict_id) if verdict_id else None
            deployments = deploys_by_verdict.get(verdict_id, []) if verdict_id else []
            orch_job = orch_state.get("jobs", {}).get(fid)

            if deployments:
                stage = "PATCHED"
            elif latest_verdict and latest_verdict.get("verdict") == "approved_for_human_review":
                stage = "APPROVED (READY TO DEPLOY)" if approval else "AWAITING APPROVAL"
            elif latest_verdict and latest_verdict.get("verdict") == "rejected":
                stage = "CANDIDATE REJECTED"
            elif latest_cand:
                stage = "CANDIDATE STAGED"
            else:
                stage = "OPEN LOOPHOLE"

            findings_summary.append({
                "finding_id": fid,
                "title": fmeta["title"],
                "type": fmeta["type"],
                "severity": fmeta["severity"],
                "source_tool": fmeta["source_tool"],
                "probe_id": fmeta["probe_id"],
                "stage": stage,
                "candidate_id": latest_cand["id"] if latest_cand else None,
                "verdict_id": verdict_id,
                "verdict": latest_verdict.get("verdict") if latest_verdict else None,
                "approved_by": approval.get("approved_by") if approval else None,
                "deploy_id": deployments[-1]["deploy_id"] if deployments else None,
                "orchestrator_status": orch_job.get("status") if orch_job else None,
            })

    # Coverage metrics from latest prober scan
    probe_rows = []
    coverage = {
        "has_scan": scan is not None,
        "scan_id": scan.get("scan_id") if scan else None,
        "scanned_at": scan.get("scanned_at") if scan else None,
        "mode": scan.get("mode") if scan else None,
        "attacks_caught": 0,
        "attacks_total": 0,
        "attack_coverage_pct": 0.0,
        "false_positives": 0,
        "benign_total": 0,
        "open_loopholes": 0,
    }

    if scan:
        s = scan.get("summary", {})
        attacks_total = s.get("attacks_total", 0)
        attacks_caught = s.get("attacks_caught", 0)
        coverage.update({
            "attacks_caught": attacks_caught,
            "attacks_total": attacks_total,
            "attack_coverage_pct": round((attacks_caught / attacks_total) * 100.0, 1) if attacks_total else 0.0,
            "false_positives": s.get("false_positives", 0),
            "benign_total": s.get("benign_total", 0),
            "open_loopholes": s.get("loopholes_found", 0),
        })
        for r in scan.get("results", []):
            probe_rows.append({
                "probe_id": r["probe_id"],
                "title": r["title"],
                "display_status": _probe_display_status(r),
                "is_loophole": r["is_loophole"],
                "severity": r.get("severity", "medium"),
                "mitre_attack": r.get("mitre_attack") or "-",
                "target": f"{r.get('resolved_target')} ({r.get('target_kind')})",
                "finding_path": r.get("finding_path"),
            })

    # Actionable next steps
    next_actions = []
    if not scan:
        next_actions.append("Run proactive loophole scan: python3 prober/run_probes.py")

    for f in findings_summary:
        if f["stage"] == "AWAITING APPROVAL" and f["verdict_id"]:
            next_actions.append(
                f"Review & approve fix for {f['finding_id']}: "
                f"python3 deploy_actor/human_approval.py {f['verdict_id']} --by <your-name> --notes \"reviewed\""
            )
        elif f["stage"] == "APPROVED (READY TO DEPLOY)" and f["verdict_id"]:
            next_actions.append(
                f"Deploy approved fix for {f['finding_id']}: "
                f"python3 deploy_actor/deploy.py {f['verdict_id']}"
            )

    open_without_cand = [f for f in findings_summary if f["stage"] == "OPEN LOOPHOLE"]
    if open_without_cand:
        next_actions.append(
            f"Run orchestrator to generate/evaluate fixes for {len(open_without_cand)} open finding(s): "
            f"python3 orchestrator/run_cycle.py"
        )

    if not next_actions and coverage["open_loopholes"] == 0 and scan:
        next_actions.append("All active probes covered. Add new evasion probes under prober/probes/ to push coverage further.")

    cross_layer = []
    adapters_dir = ROOT / "prober" / "adapters"
    if adapters_dir.exists():
        if str(adapters_dir) not in sys.path:
            sys.path.insert(0, str(adapters_dir))
        try:
            import cross_layer as cross_layer_mod  # noqa: E402
            cross_layer = cross_layer_mod.evaluate_cross_layer_matrix(live_lab=False)
        except Exception:
            cross_layer = []

    return {
        "generated_at": generated_at,
        "coverage": coverage,
        "probes": probe_rows,
        "cross_layer_matrix": cross_layer,
        "findings": findings_summary,
        "next_actions": next_actions,
    }


def render_markdown(report: dict) -> str:
    c = report["coverage"]
    lines = [
        "# Frugal — Loophole & Defense Coverage Report",
        "",
        f"**Generated at:** {report['generated_at']}",
    ]
    if c["has_scan"]:
        lines.extend([
            f"**Latest Probe Scan:** `{c['scan_id']}` ({c['scanned_at']}, mode: `{c['mode']}`)",
            "",
            "## Coverage Summary",
            "",
            f"- **Attack Detection Coverage:** `{c['attacks_caught']}/{c['attacks_total']}` ({c['attack_coverage_pct']}%)",
            f"- **False Positives:** `{c['false_positives']}/{c['benign_total']}`",
            f"- **Active Loopholes Highlighted:** `{c['open_loopholes']}`",
            "",
            "## Active Probe Matrix",
            "",
            "| Status | Probe ID | Severity | MITRE | Target | Description |",
            "|---|---|---|---|---|---|",
        ])
        for p in report["probes"]:
            badge = f"**{p['display_status']}**" if p["is_loophole"] else p["display_status"]
            lines.append(
                f"| {badge} | `{p['probe_id']}` | {p['severity']} | {p['mitre_attack']} | `{p['target']}` | {p['title']} |"
            )
    else:
        lines.extend([
            "",
            "> No probe scan results found (`prober/results/latest.json` missing). Run `python3 prober/run_probes.py` first.",
        ])

    if report.get("cross_layer_matrix"):
        lines.extend([
            "",
            "## Cross-Layer Defense Matrix (Host vs. Suricata NIDS vs. Wazuh HIDS)",
            "",
            "| Scenario | Host Detector | Suricata NIDS | Wazuh HIDS | Notes |",
            "|---|---|---|---|---|",
        ])
        for row in report["cross_layer_matrix"]:
            layers = row["layers"]
            h_v = layers["host_detector"]["verdict"]
            s_v = layers["suricata_nids"]["verdict"]
            w_v = layers["wazuh_hids"]["verdict"]
            note = layers["wazuh_hids"]["detail"] if w_v != "COVERED" else "All layers aligned"
            lines.append(
                f"| `{row['scenario_id']}` — {row['title']} | {h_v} | {s_v} | **{w_v}** | {note} |"
            )

    lines.extend([
        "",
        "## Findings & Remediation Pipeline",
        "",
    ])
    if report["findings"]:
        lines.extend([
            "| Stage | Finding ID | Type | Candidate | Verdict | Deploy |",
            "|---|---|---|---|---|---|",
        ])
        for f in report["findings"]:
            lines.append(
                f"| **{f['stage']}** | `{f['finding_id']}` | {f['type']} | "
                f"`{f['candidate_id'] or '-'}` | `{f['verdict_id'] or '-'}` | `{f['deploy_id'] or '-'}` |"
            )
    else:
        lines.append("_No findings recorded in `candidates/` yet._")

    lines.extend([
        "",
        "## Actionable Next Steps",
        "",
    ])
    for idx, action in enumerate(report["next_actions"], 1):
        lines.append(f"{idx}. {action}")
    lines.append("")
    return "\n".join(lines)


def render_terminal(report: dict) -> str:
    c = report["coverage"]
    out = ["=== Frugal Loophole & Defense Coverage Report ==="]
    out.append(f"Generated : {report['generated_at']}")
    if c["has_scan"]:
        out.append(f"Last Scan : {c['scan_id']} ({c['scanned_at']}, mode={c['mode']})")
        out.append(
            f"Coverage  : {c['attacks_caught']}/{c['attacks_total']} attacks caught "
            f"({c['attack_coverage_pct']}%) | False positives: {c['false_positives']}/{c['benign_total']} | "
            f"Active loopholes: {c['open_loopholes']}"
        )
        out.append("")
        out.append("Active Probes:")
        for p in report["probes"]:
            tag = f"[{p['display_status']}]"
            out.append(f"  {tag:<16} {p['probe_id']:<34} sev={p['severity']:<6} mitre={p['mitre_attack']:<9} {p['title']}")
    else:
        out.append("Last Scan : (none — run `python3 prober/run_probes.py`)")

    if report.get("cross_layer_matrix"):
        out.append("")
        out.append("Cross-Layer Defense Matrix (Host | Suricata | Wazuh):")
        for row in report["cross_layer_matrix"]:
            layers = row["layers"]
            h_v = layers["host_detector"]["verdict"]
            s_v = layers["suricata_nids"]["verdict"]
            w_v = layers["wazuh_hids"]["verdict"]
            out.append(
                f"  {row['scenario_id']:<26} Host={h_v:<10} Suricata={s_v:<10} Wazuh={w_v:<10} | {row['title']}"
            )
            if w_v != "COVERED":
                out.append(f"      -> Wazuh detail: {layers['wazuh_hids']['detail']}")

    out.append("")
    out.append("Findings & Pipeline Status:")
    if report["findings"]:
        for f in report["findings"]:
            tag = f"[{f['stage']}]"
            detail = f"cand={f['candidate_id'] or '-'} verdict={f['verdict_id'] or '-'} deploy={f['deploy_id'] or '-'}"
            out.append(f"  {tag:<28} {f['finding_id']}  ({detail})")
    else:
        out.append("  (none)")

    out.append("")
    out.append("Next Actions:")
    for idx, action in enumerate(report["next_actions"], 1):
        out.append(f"  {idx}. {action}")
    return "\n".join(out)


def write_reports(report: dict, reports_dir: Path = DEFAULT_REPORTS_DIR) -> tuple[Path, Path]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    md_path = reports_dir / "loophole_summary.md"
    json_path = reports_dir / "loophole_summary.json"
    md_path.write_text(render_markdown(report))
    json_path.write_text(json.dumps(report, indent=2) + "\n")
    return md_path, json_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate Frugal loophole & coverage report.")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    parser.add_argument("--no-write", action="store_true", help="Do not write reports/loophole_summary.* files.")
    args = parser.parse_args(argv)

    report = build_report()
    if not args.no_write:
        md_path, json_path = write_reports(report)
    else:
        md_path = json_path = None

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_terminal(report))
        if md_path and json_path:
            print(f"\nReports written: {md_path}, {json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
