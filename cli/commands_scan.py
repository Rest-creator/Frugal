"""Action-first `frugal scan <target_url>` + backward-compatible tool scan."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

import config
import frugal_tui as tui
from prober import verifier
from reporter import incident_ledger, security_report

from .commands_core import cmd_fix
from .common import ROOT, load_report_data, section_header

_BARE_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?(?:/.*)?$")
_SEV_ORDER = ("critical", "high", "medium", "low", "info")


def _classify_target_type(target_str: str | None) -> str:
    if not target_str:
        return "self-audit"
    if target_str.startswith(("http://", "https://")):
        return "url"
    p = Path(target_str).expanduser()
    if p.exists():
        if p.is_file() and p.suffix.lower() in {".log", ".jsonl"}:
            return "logs"
        return "codebase"
    if _BARE_HOST_RE.match(target_str.strip()):
        return "url"
    return "codebase"


def _normalize_url_target(raw: str) -> str:
    s = raw.strip()
    if not s.startswith(("http://", "https://")):
        return f"https://{s}"
    return s


def _sev_color(sev: str) -> str:
    s = sev.lower()
    if s == "critical":
        return f"1;{tui.RED}"
    if s == "high":
        return f"1;{tui.AMBER}"
    if s == "medium":
        return tui.AMBER
    return tui.WHITE


def _run_url_verified_scan(args: argparse.Namespace, raw_target: str) -> int:
    """High-signal action-first web scan: scan -> verify -> deduplicate -> report."""
    target_url = _normalize_url_target(raw_target)
    scope_path = Path(args.scope_file) if getattr(args, "scope_file", None) else config.SCOPE_FILE
    ledger_path = Path(args.ledger) if getattr(args, "ledger", None) else config.INCIDENTS_LEDGER_FILE
    report_dir = Path(args.report_dir) if getattr(args, "report_dir", None) else config.REPORT_DIR
    show_all = bool(getattr(args, "all", False))
    as_json = bool(getattr(args, "json", False))

    scan_res = verifier.run_verified_url_scan(target_url, scope_path=scope_path)
    if not scan_res.get("ok"):
        if as_json:
            print(json.dumps(scan_res, indent=2))
        else:
            tag = "SCOPE BLOCKED" if scan_res.get("blocked") else "SCAN ERROR"
            print(f"  {tui.badge(tag)} {scan_res.get('error')}", file=sys.stderr)
        return 1

    origin = scan_res["target"]
    confirmed_findings = scan_res["confirmed"]
    false_positives = scan_res["false_positives"]

    # Record deduplicated CONFIRMED incidents in ledger (and compact legacy per-route duplicates)
    ledger_summary = incident_ledger.record_incidents(origin, confirmed_findings, ledger_path=ledger_path)

    # Reconcile previously open incidents on this target that are no longer confirmed
    # (including legacy unverified SPA soft-404 findings or patched headers)
    active_fps: set[str] = set()
    for f in confirmed_findings:
        _inc_id, fp = incident_ledger.compute_fingerprint(
            origin,
            str(f.get("vuln_class") or f.get("rule_id") or "unknown"),
            severity=str(f.get("severity") or "medium"),
        )
        active_fps.add(fp)
    mitigated_ids = incident_ledger.reconcile_mitigated(
        origin,
        None,
        active_fps,
        ledger_path=ledger_path,
    )

    # Refresh agent-ready Markdown security report
    rep = security_report.generate_domain_security_report(
        origin,
        ledger_path=ledger_path,
        scope_path=scope_path,
        report_dir=report_dir,
        false_positives=false_positives,
    )

    target_incidents = incident_ledger.query_incidents(target=origin, ledger_path=ledger_path)
    open_incidents = [r for r in target_incidents if r.get("status") == "open"]

    if as_json:
        payload = {
            "ok": True,
            "target": origin,
            "baseline": scan_res["baseline"],
            "checked_header_routes": scan_res["checked_header_routes"],
            "confirmed_incidents": open_incidents,
            "false_positives": false_positives,
            "ledger_summary": ledger_summary,
            "mitigated": mitigated_ids,
            "report_path": str(rep["path"]),
        }
        print(json.dumps(payload, indent=2))
        return 0

    bl = scan_res["baseline"] or {}
    section_header(f"Security Scan  ·  {origin}")
    print(
        f"  Baseline : HTTP {bl.get('status_code', '-')} ({bl.get('content_type') or 'unknown'}, "
        f"{bl.get('body_length', 0)}B) via {bl.get('probe_path', '-')}"
    )
    print(
        f"  Findings : {len(open_incidents)} CONFIRMED open  ·  "
        f"{len(false_positives)} FALSE_POSITIVE suppressed  ·  "
        f"{len(mitigated_ids)} newly mitigated"
    )
    print()

    if not open_incidents:
        print(f"  {tui.style('CLEAN — 0 confirmed vulnerabilities detected.', f'1;{tui.EMERALD}')}")
    else:
        print(f"  {'ID':<18} {'SEVERITY':<10} {'RULE':<26} {'STATUS':<10} AFFECTED PATHS")
        print(f"  {'-' * 18} {'-' * 10} {'-' * 26} {'-' * 10} {'-' * 30}")
        for sev in _SEV_ORDER:
            rows = [r for r in open_incidents if str(r.get("severity", "")).lower() == sev]
            for r in rows:
                paths_str = ", ".join(r.get("affected_paths") or ["/"])
                sev_lbl = tui.style(f"{sev.upper():<10}", _sev_color(sev))
                print(
                    f"  {r['incident_id']:<18} {sev_lbl} {str(r.get('vuln_class', '')):<26} "
                    f"{'CONFIRMED':<10} {paths_str}"
                )

    if show_all and false_positives:
        print()
        print(f"  {tui.style('Suppressed False Positives (--all):', tui.WHITE_BOLD)}")
        print(f"  {'PATH':<18} {'RULE':<24} {'HTTP':<6} {'VERDICT':<16} REASON")
        print(f"  {'-' * 18} {'-' * 24} {'-' * 6} {'-' * 16} {'-' * 30}")
        for fp in false_positives:
            print(
                f"  {str(fp.get('path', '')):<18} {str(fp.get('rule_id', '')):<24} "
                f"{str(fp.get('status_code', 0)):<6} {'FALSE_POSITIVE':<16} {fp.get('reason', '')}"
            )
    elif false_positives:
        print()
        print(
            f"  {tui.style(f'Tip: {len(false_positives)} soft-404 / signature-mismatch false positive(s) suppressed. Re-run with --all to inspect.', tui.DIM)}"
        )

    print()
    print(f"  Report   : {rep['path']}")
    if open_incidents:
        first_id = open_incidents[0]["incident_id"]
        print(f"  Verify   : frugal verify {first_id}   (or: frugal verify --all)")
    print()
    return 0


def _pick_scan_target_interactive() -> str | None:
    options: list[tuple[str, str]] = [
        ("__self_audit__", "Self-audit only  (probe & self-learn on Frugal's own tools)"),
    ]
    hbec_dir = Path.home() / "Projects" / "HBEC"
    if hbec_dir.exists():
        options.append((str(hbec_dir), f"HBEC codebase  ({hbec_dir})"))
    options.append((str(ROOT), f"Frugal workspace  ({ROOT})"))
    options.append(("__custom__", "Custom directory, file, or URL..."))

    chosen = tui.interactive_select("Select scan target", options)
    if chosen is None:
        return None
    if chosen == "__self_audit__":
        return ""
    if chosen == "__custom__":
        return input("  Target path or URL: ").strip()
    return chosen


def _run_tool_against_target(tool, target_str: str) -> tuple[int, list[str], str]:
    exe_path, target_kind = tool.resolve_executable_for_target(target_str, ROOT)
    timeout_s = 240 if tool.runtime == "docker" else 60
    try:
        proc = subprocess.run(
            [sys.executable, str(exe_path), target_str],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        alerts = [ln.strip() for ln in proc.stdout.splitlines() if "ALERT:" in ln]
        return proc.returncode, alerts, target_kind
    except subprocess.TimeoutExpired:
        return -1, [f"ALERT: [timeout] tool timed out after {timeout_s}s"], target_kind
    except OSError as exc:
        return -1, [f"ALERT: [error] {exc}"], target_kind


def cmd_scan(args: argparse.Namespace) -> int:
    """Fast verified URL scan (default for URLs) or legacy tool-by-tool local/self-audit scan."""
    raw_target = getattr(args, "target_url", None) or getattr(args, "target_path", None)

    # Action-first web URL workflow whenever a URL/domain is supplied without --tools
    if raw_target and not getattr(args, "tools", None) and _classify_target_type(raw_target) == "url":
        return _run_url_verified_scan(args, raw_target)

    for sub in ("tools", "prober"):
        p = str(ROOT / sub)
        if p not in sys.path:
            sys.path.insert(0, p)
    import registry  # noqa: E402
    import run_probes  # noqa: E402

    all_tools = registry.list_tools()

    target_str = raw_target
    if target_str is None and not args.tools and sys.stdin.isatty() and sys.stdout.isatty():
        picked = _pick_scan_target_interactive()
        if picked is None:
            return 0
        target_str = picked or None
        if target_str and _classify_target_type(target_str) == "url":
            return _run_url_verified_scan(args, target_str)

    target_type = _classify_target_type(target_str)

    if args.tools:
        if args.tools.strip().lower() == "all":
            selected_tools = all_tools
        else:
            wanted = [t.strip() for t in args.tools.split(",") if t.strip()]
            selected_tools = []
            for wid in wanted:
                t = registry.get_tool(wid)
                if t is None:
                    print(f"Error: unknown tool '{wid}'. Available: {', '.join(x.id for x in all_tools)}", file=sys.stderr)
                    return 1
                selected_tools.append(t)
    elif sys.stdin.isatty() and sys.stdout.isatty():
        picker_items = [
            (
                t.id,
                f"{t.id:<20} [{t.runtime.upper()}]  {t.description}",
                t.runtime == "native" and ((target_type in t.target_types) or (target_type == "self-audit")),
            )
            for t in all_tools
        ]
        chosen_ids = tui.interactive_multiselect("Select cybersecurity tools to run", picker_items)
        if not chosen_ids:
            return 0
        selected_tools = [t for t in all_tools if t.id in chosen_ids]
    else:
        selected_tools = registry.list_tools(include_docker=False)

    target_label = target_str or "self-audit only"
    auto_igm = bool(getattr(args, "auto_igm", False)) and not bool(getattr(args, "no_auto_igm", False))
    provider = args.provider or "auto"

    if not args.json:
        section_header(f"Active Security Scan  ·  {target_label}")
        print(f"  Tools     : {', '.join(t.id for t in selected_tools)}")
        print(f"  Target    : {target_label} ({target_type})")
        print()

    summary: dict = {"target": target_str, "target_type": target_type, "tools_run": [], "pending_approvals": []}

    for tool in selected_tools:
        if not args.json:
            print(tui.style(f"==> [{tool.id}] {tool.name}", tui.WHITE_BOLD))

        tool_entry: dict = {
            "tool_id": tool.id,
            "runtime": tool.runtime,
            "target_alerts": [],
            "self_audit_loopholes": [],
            "auto_igm_results": [],
        }

        if target_str:
            if target_type in tool.target_types:
                rc, alerts, tkind = _run_tool_against_target(tool, target_str)
                tool_entry["target_alerts"] = alerts
                tool_entry["target_kind"] = tkind
                if not args.json:
                    if alerts:
                        print(f"    {tui.badge('ALERT')} {len(alerts)} alert(s) on target ({tkind}):")
                        for al in alerts[:10]:
                            print(f"      {tui.style('!', tui.RED)} {al}")
                        if len(alerts) > 10:
                            print(f"      {tui.style(f'... and {len(alerts) - 10} more', tui.DIM)}")
                    elif rc == 0:
                        print(f"    {tui.badge('CLEAN')} 0 alerts on target ({tkind})")
                    else:
                        print(f"    {tui.badge('SKIPPED')} tool exited rc={rc} on target")
            elif not args.json:
                print(f"    {tui.style(f'Target scan skipped ({tool.id} targets {tool.target_types}, got {target_type})', tui.DIM)}")

        tool_loopholes = []
        for probe_tool_ref in tool.probe_target_tools:
            probe_scan = run_probes.run_all_probes(
                target_tool_filter=probe_tool_ref,
                emit_findings=not args.no_emit,
            )
            for r in probe_scan["results"]:
                if r.get("is_loophole"):
                    tool_loopholes.append(r)

        tool_entry["self_audit_loopholes"] = [
            {"probe_id": r["probe_id"], "status": r["status"], "finding_path": r.get("finding_path")}
            for r in tool_loopholes
        ]

        if not args.json:
            if not tool.probe_target_tools:
                print(f"    {tui.style(f'Self-audit probes: n/a ({tool.runtime} scanner)', tui.DIM)}")
            elif not tool_loopholes:
                print(f"    {tui.badge('COVERED')} Self-audit: 0 tool loopholes")
            else:
                print(f"    {tui.badge(f'{len(tool_loopholes)} LOOPHOLE(S)')}")
                for lp in tool_loopholes:
                    print(f"      {tui.style('✗', tui.RED)} {lp['probe_id']}  {tui.style(lp['title'], tui.DIM)}")

        if auto_igm and tool_loopholes and not args.no_emit:
            for r in tool_loopholes:
                fpath = r.get("finding_path")
                if not fpath:
                    continue
                fid = Path(fpath).stem
                if not args.json:
                    print(f"\n    {tui.style(f'Auto-IGM -> {fid}', f'1;{tui.EMERALD}')}")
                cmd_fix(argparse.Namespace(
                    finding_id=fid,
                    generator="llm",
                    provider=provider,
                    model=None,
                    max_attempts=2,
                ))

        summary["tools_run"].append(tool_entry)
        if not args.json:
            print()

    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    full = load_report_data()
    cov = full["coverage"]
    print(tui.style("─" * 64, tui.DIM_DARK))
    if cov["has_scan"]:
        print(f"  Summary : {cov['attacks_caught']}/{cov['attacks_total']} ({cov['attack_coverage_pct']}%) attacks caught · {cov['open_loopholes']} open loophole(s)")
    print()
    return 0
