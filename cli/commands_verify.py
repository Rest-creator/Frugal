"""Action-first `frugal verify <incident_id> | --all` subcommand.

Re-runs only the exact rule for a recorded incident (or all open incidents),
updates `reporter/incident_ledger.py` (`OPEN -> MITIGATED` on pass, `OPEN` /
`REGRESSED` on failure), and refreshes `<report_dir>/<domain>/security_report.md`
with zero IGM noise.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import config
import frugal_tui as tui
from prober import verifier
from reporter import incident_ledger, security_report

from .common import section_header


def _refresh_domain_reports(
    targets: set[str],
    *,
    ledger_path: Path,
    scope_path: Path,
    report_dir: Path,
) -> list[str]:
    written: list[str] = []
    for tgt in sorted(t for t in targets if t):
        rep = security_report.generate_domain_security_report(
            tgt,
            ledger_path=ledger_path,
            scope_path=scope_path,
            report_dir=report_dir,
        )
        written.append(str(rep["path"]))
    return written


def _transition_badge(transition: str) -> str:
    t = transition.upper()
    if t == "FIXED":
        return tui.style("FIXED", f"1;{tui.EMERALD}")
    if t == "STILL MITIGATED":
        return tui.style("STILL MITIGATED", tui.EMERALD)
    if t == "REGRESSED":
        return tui.style("REGRESSED", f"1;{tui.RED}")
    return tui.style("STILL OPEN", f"1;{tui.AMBER}")


def cmd_verify(args: argparse.Namespace) -> int:
    """Re-verify one incident ID or all currently open incidents."""
    ledger_path = Path(args.ledger) if getattr(args, "ledger", None) else config.INCIDENTS_LEDGER_FILE
    scope_path = Path(args.scope_file) if getattr(args, "scope_file", None) else config.SCOPE_FILE
    report_dir = Path(args.report_dir) if getattr(args, "report_dir", None) else config.REPORT_DIR
    as_json = bool(getattr(args, "json", False))
    verify_all = bool(getattr(args, "all", False))
    include_mitigated = bool(getattr(args, "include_mitigated", False))
    target_filter = getattr(args, "target", None)
    incident_id = getattr(args, "incident_id", None)

    if not verify_all and not incident_id:
        print("Usage: frugal verify <incident_id>  OR  frugal verify --all", file=sys.stderr)
        return 2

    if incident_id and not verify_all:
        inc = incident_ledger.get_incident(incident_id, ledger_path=ledger_path)
        if inc is None:
            msg = f"Incident not found in ledger: {incident_id}"
            if as_json:
                print(json.dumps({"ok": False, "error": msg}, indent=2))
            else:
                print(f"Error: {msg}", file=sys.stderr)
            return 1

        res = verifier.verify_single_incident(inc, scope_path=scope_path)
        if not res.get("ok"):
            if as_json:
                print(json.dumps(res, indent=2))
            else:
                print(f"Error: {res.get('error')}", file=sys.stderr)
            return 1

        updated = incident_ledger.update_incident_verification(
            inc["incident_id"],
            passed=bool(res["passed"]),
            evidence_snippet=str(res.get("evidence") or ""),
            affected_paths=res.get("failing_paths") or None,
            ledger_path=ledger_path,
        )
        reports = _refresh_domain_reports(
            {str(inc.get("target") or "")},
            ledger_path=ledger_path,
            scope_path=scope_path,
            report_dir=report_dir,
        )
        payload = {
            **res,
            "incident": updated,
            "report_path": reports[0] if reports else None,
        }
        if as_json:
            print(json.dumps(payload, indent=2))
            return 0 if res["passed"] else 1

        section_header(f"Verify Incident  ·  {inc['incident_id']}")
        print(
            f"  Result   : {_transition_badge(res['transition'])}  "
            f"({res['previous_status'].upper()} -> {res['new_status'].upper()})"
        )
        print(f"  Rule     : {res['vuln_class']}  [{str(res.get('severity', 'medium')).upper()}]")
        print(f"  Target   : {res['target']}  (checked: {', '.join(res.get('checked_paths') or [])})")
        if res.get("failing_paths"):
            print(f"  Failing  : {', '.join(res['failing_paths'])}")
        print(f"  Evidence : {res.get('evidence', '-')}")
        if reports:
            print(f"  Report   : {reports[0]}")
        print()
        return 0 if res["passed"] else 1

    # --all mode: verify every OPEN incident (and optionally MITIGATED for regression checks)
    status_filter = None if include_mitigated else "open"
    candidates = incident_ledger.query_incidents(
        status=status_filter,
        target=target_filter,
        ledger_path=ledger_path,
    )
    if not candidates:
        payload = {
            "ok": True,
            "checked": 0,
            "counts": {"FIXED": 0, "STILL OPEN": 0, "REGRESSED": 0, "STILL MITIGATED": 0, "ERROR": 0},
            "results": [],
            "report_paths": [],
        }
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            section_header("Verify All Open Incidents")
            print(f"  {tui.style('0 open incidents in ledger — nothing to verify.', tui.EMERALD)}")
            print()
        return 0

    results: list[dict] = []
    counts = {"FIXED": 0, "STILL OPEN": 0, "REGRESSED": 0, "STILL MITIGATED": 0, "ERROR": 0}
    touched_targets: set[str] = set()

    for inc in candidates:
        res = verifier.verify_single_incident(inc, scope_path=scope_path)
        if not res.get("ok"):
            counts["ERROR"] += 1
            results.append({
                "incident_id": inc["incident_id"],
                "vuln_class": inc.get("vuln_class", "unknown"),
                "severity": inc.get("severity", "medium"),
                "target": inc.get("target", ""),
                "transition": "ERROR",
                "error": res.get("error"),
            })
            continue

        incident_ledger.update_incident_verification(
            inc["incident_id"],
            passed=bool(res["passed"]),
            evidence_snippet=str(res.get("evidence") or ""),
            affected_paths=res.get("failing_paths") or None,
            ledger_path=ledger_path,
        )
        tr = str(res["transition"]).upper()
        counts[tr] = counts.get(tr, 0) + 1
        touched_targets.add(str(inc.get("target") or ""))
        results.append(res)

    reports = _refresh_domain_reports(
        touched_targets,
        ledger_path=ledger_path,
        scope_path=scope_path,
        report_dir=report_dir,
    )

    payload = {
        "ok": counts["STILL OPEN"] == 0 and counts["REGRESSED"] == 0 and counts["ERROR"] == 0,
        "checked": len(results),
        "counts": counts,
        "results": results,
        "report_paths": reports,
    }
    if as_json:
        print(json.dumps(payload, indent=2))
        return 0 if payload["ok"] else 1

    section_header(f"Verification Diff  ·  {len(results)} incident(s) checked")
    print(f"  {'ID':<18} {'SEV':<8} {'RULE':<26} {'RESULT':<16} PATHS")
    print(f"  {'-' * 18} {'-' * 8} {'-' * 26} {'-' * 16} {'-' * 24}")
    for r in results:
        sev = str(r.get("severity", "medium")).upper()
        tr = str(r.get("transition", "ERROR"))
        paths_col = ", ".join(r.get("failing_paths") or r.get("checked_paths") or [])
        if tr == "ERROR":
            tr_txt = tui.style("ERROR", tui.RED)
            paths_col = str(r.get("error") or "")[:50]
        else:
            tr_txt = _transition_badge(tr)
        print(f"  {r['incident_id']:<18} {sev:<8} {str(r.get('vuln_class', '')):<26} {tr_txt:<26} {paths_col}")

    print()
    print(
        f"  Summary  : FIXED={counts['FIXED']}  ·  STILL OPEN={counts['STILL OPEN']}  ·  "
        f"REGRESSED={counts['REGRESSED']}"
        + (f"  ·  ERROR={counts['ERROR']}" if counts["ERROR"] else "")
    )
    for rp in reports:
        print(f"  Report   : {rp}")
    print()
    return 0 if payload["ok"] else 1
