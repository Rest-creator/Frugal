"""Interactive and batch `frugal scan` subcommand."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import frugal_tui as tui

from .commands_core import cmd_fix
from .common import ROOT, load_report_data, section_header


def _classify_target_type(target_str: str | None) -> str:
    if not target_str:
        return "self-audit"
    if target_str.startswith(("http://", "https://")):
        return "url"
    p = Path(target_str).expanduser()
    if p.is_file() and p.suffix.lower() in {".log", ".jsonl"}:
        return "logs"
    return "codebase"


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
    """Tool-by-tool interactive security scan with self-audit & automatic inline IGM+IEM."""
    for sub in ("tools", "prober"):
        p = str(ROOT / sub)
        if p not in sys.path:
            sys.path.insert(0, p)
    import registry  # noqa: E402
    import run_probes  # noqa: E402

    all_tools = registry.list_tools()

    target_str = args.target_path
    if target_str is None and not args.tools and sys.stdin.isatty() and sys.stdout.isatty():
        picked = _pick_scan_target_interactive()
        if picked is None:
            return 0
        target_str = picked or None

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
    auto_igm = not args.no_auto_igm
    provider = args.provider or "auto"

    if not args.json:
        section_header(f"Active Security Scan  ·  {target_label}")
        mode_note = f"auto-IGM ON ({provider})" if auto_igm else "auto-IGM OFF"
        print(f"  Tools : {tui.style(', '.join(t.id for t in selected_tools), tui.WHITE)}   {tui.style(f'({mode_note})', tui.DIM)}")
        print()

    existing_report = load_report_data()
    already_awaiting = {
        f["finding_id"]: f["verdict_id"]
        for f in existing_report["findings"]
        if f["stage"] in ("AWAITING APPROVAL", "APPROVED (READY TO DEPLOY)")
    }

    scan_summary = {
        "target": target_label,
        "target_type": target_type,
        "auto_igm": auto_igm,
        "tools_run": [],
        "pending_approvals": [],
    }

    total = len(selected_tools)
    for idx, tool in enumerate(selected_tools, 1):
        prefix = tui.style(f"[{idx}/{total}]", tui.DIM)
        tool_entry: dict = {
            "tool_id": tool.id,
            "target_alerts": [],
            "self_audit_loopholes": [],
            "auto_igm_results": [],
        }

        if not args.json:
            print(f"  {prefix} {tui.style(tool.name, tui.WHITE_BOLD)} {tui.style(f'({tool.id} · {tool.runtime})', tui.DIM)}")

        if target_str and target_type in tool.target_types:
            rc, alerts, kind = _run_tool_against_target(tool, target_str)
            tool_entry["target_alerts"] = alerts
            if not args.json:
                if alerts:
                    print(f"        Target scan [{kind}] : {tui.badge(f'{len(alerts)} FINDING(S)')}")
                    for sample in alerts[:5]:
                        print(f"          {tui.style('·', tui.DIM)} {sample}")
                    if len(alerts) > 5:
                        print(f"          {tui.style(f'... +{len(alerts) - 5} more', tui.DIM)}")
                elif rc == 0:
                    print(f"        Target scan [{kind}] : {tui.badge('CLEAN')} (0 alerts)")
                else:
                    print(f"        Target scan [{kind}] : {tui.badge('ERROR')} (exit {rc})")
        elif target_str and not args.json:
            print(f"        Target scan        : {tui.style(f'skipped (tool targets {tool.target_types}, not {target_type})', tui.DIM)}")

        tool_loopholes = []
        for probe_tool_ref in tool.probe_target_tools:
            probe_scan = run_probes.run_all_probes(
                target_tool_filter=probe_tool_ref,
                emit_findings=not args.no_emit,
            )
            for r in probe_scan["results"]:
                if r["is_loophole"]:
                    tool_loopholes.append(r)

        tool_entry["self_audit_loopholes"] = [
            {"probe_id": r["probe_id"], "status": r["status"], "finding_path": r.get("finding_path")}
            for r in tool_loopholes
        ]

        if not args.json:
            if not tool.probe_target_tools:
                print(f"        Self-audit probes  : {tui.style(f'n/a (external {tool.runtime} scanner)', tui.DIM)}")
            elif not tool_loopholes:
                print(f"        Self-audit probes  : {tui.badge('COVERED')} (0 tool loopholes)")
            else:
                print(f"        Self-audit probes  : {tui.badge(f'{len(tool_loopholes)} LOOPHOLE(S)')}")
                for r in tool_loopholes:
                    print(f"          {tui.style('!', tui.RED)} {r['probe_id']} — {r['title']}")

        if auto_igm and tool_loopholes and not args.no_emit:
            for r in tool_loopholes:
                fpath = r.get("finding_path")
                if not fpath:
                    continue
                fid = Path(fpath).stem
                if fid in already_awaiting:
                    vid = already_awaiting[fid]
                    tool_entry["auto_igm_results"].append({"finding_id": fid, "status": "already_awaiting", "verdict_id": vid})
                    scan_summary["pending_approvals"].append({"finding_id": fid, "verdict_id": vid})
                    if not args.json:
                        print(f"        Self-learning IGM  : {tui.badge('AWAITING APPROVAL')} {fid} ({vid})")
                    continue

                if not args.json:
                    print(f"        Self-learning IGM  : {tui.style(f'generating & evaluating fix for {fid} via {provider}...', tui.DIM)}")
                fix_rc = cmd_fix(
                    argparse.Namespace(
                        finding_id=fid,
                        generator="llm",
                        provider=provider,
                        model=None,
                        max_attempts=2,
                    )
                )
                refreshed = load_report_data()
                matched_f = next((x for x in refreshed["findings"] if x["finding_id"] == fid), None)
                vid = matched_f.get("verdict_id") if matched_f else None
                stage = matched_f.get("stage") if matched_f else ("failed" if fix_rc != 0 else "done")
                tool_entry["auto_igm_results"].append({"finding_id": fid, "status": stage, "verdict_id": vid})
                if vid and stage == "AWAITING APPROVAL":
                    scan_summary["pending_approvals"].append({"finding_id": fid, "verdict_id": vid})

        if not args.json:
            print()
        scan_summary["tools_run"].append(tool_entry)

    run_probes.run_all_probes(emit_findings=False)
    subprocess.run([sys.executable, str(ROOT / "reporter" / "loophole_report.py")], cwd=str(ROOT), capture_output=True)

    if args.json:
        print(json.dumps(scan_summary, indent=2))
        return 0

    if scan_summary["pending_approvals"]:
        print(f"  {tui.style('Self-Learning Fixes Ready for Human Approval (ADR-005):', tui.WHITE_BOLD)}")
        seen = set()
        for item in scan_summary["pending_approvals"]:
            vid = item["verdict_id"]
            if vid in seen:
                continue
            seen.add(vid)
            print(f"    {tui.style('>', tui.EMERALD)} frugal approve {vid} --by <your-name> --notes \"reviewed\"")
            print(f"    {tui.style('>', tui.EMERALD)} frugal deploy {vid}")
        print()
    return 0
