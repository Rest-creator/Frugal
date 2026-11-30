#!/usr/bin/env python3
"""Frugal — Unified Operator CLI (V2 — Daytona-inspired TUI, stdlib-only).

Running `./frugal` with no arguments opens the two-column interactive home
screen. Every subcommand shells out to Frugal's isolated actors so separation
of duties (ADR-001..008) is strictly preserved.

Subcommands:
  frugal                        Interactive two-column home screen
  frugal status                 Defense coverage, open loopholes, pending approvals & providers
  frugal providers              Check readiness of subscribed CLI agents (claude, codex, agy)
  frugal scan                   Actively probe live defenses for loopholes & emit findings
  frugal report                 Full loophole & defense coverage report
  frugal fix [finding_id]       Generate & evaluate fix via CLI agent (picker if omitted)
  frugal cycle                  Run one orchestrator cycle across open findings
  frugal approve [verdict_id]   Human-approve an IEM verdict (picker if omitted; ADR-005)
  frugal deploy [verdict_id]    Deploy an approved verdict to live.py & re-probe
  frugal rollback <deploy_id>   Roll back a deployment from version_ledger.jsonl
  frugal promote-test <path>    Human-promote a probe/proposal into benchmarks/adaptive/
"""
from __future__ import annotations

import argparse
import getpass
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import frugal_tui as tui  # noqa: E402


def _run_passthrough(cmd: list[str]) -> int:
    proc = subprocess.run(cmd, cwd=str(ROOT))
    return proc.returncode


def _load_report_data() -> dict:
    sys.path.insert(0, str(ROOT / "reporter"))
    import loophole_report  # noqa: E402

    return loophole_report.build_report()


def _coverage_badge_text(report: dict) -> str:
    c = report["coverage"]
    if not c["has_scan"]:
        return "no scan yet"
    return f"{c['attacks_caught']}/{c['attacks_total']} covered · {c['open_loopholes']} loopholes"


def _section_header(title: str) -> None:
    print()
    print(f"  {tui.style('Frugal', f'1;{tui.EMERALD}')}  {tui.style('·', tui.DIM_DARK)}  {tui.style(title, tui.WHITE_BOLD)}")
    print(f"  {tui.style('-' * 56, tui.DIM_DARK)}")


def cmd_home(parser: argparse.ArgumentParser) -> int:
    report = _load_report_data()
    coverage_line = _coverage_badge_text(report)

    menu_items = [
        ("status", "frugal status", "view coverage & open loopholes"),
        ("scan", "frugal scan", "actively probe defenses for gaps"),
        ("fix", "frugal fix", "generate & evaluate fix via CLI agent"),
        ("approve", "frugal approve", "human-approve a verified fix"),
        ("deploy", "frugal deploy", "deploy approved fix & re-probe"),
        ("providers", "frugal providers", "check claude / codex / agy"),
        ("matrix", "frugal matrix", "cross-layer Host vs Suricata vs Wazuh"),
        ("report", "frugal report", "full coverage & findings matrix"),
        ("help", "view all commands", ""),
    ]

    choice = tui.interactive_home(menu_items, coverage_line=coverage_line)
    if choice is None:
        return 0

    if choice == "help":
        parser.print_help()
        return 0
    if choice == "status":
        return cmd_status(argparse.Namespace())
    if choice == "scan":
        return cmd_scan(
            argparse.Namespace(
                target_path=None,
                tools=None,
                provider="auto",
                no_auto_igm=False,
                no_emit=False,
                json=False,
            )
        )
    if choice == "providers":
        return cmd_providers(argparse.Namespace())
    if choice == "matrix":
        return cmd_matrix(argparse.Namespace(live_lab=False, json=False))
    if choice == "report":
        return cmd_report(argparse.Namespace(json=False, no_write=False))
    if choice == "fix":
        return cmd_fix(argparse.Namespace(finding_id=None, generator="llm", provider="auto", model=None, max_attempts=3))
    if choice == "approve":
        return cmd_approve(argparse.Namespace(verdict_id=None, by=None, notes=""))
    if choice == "deploy":
        return cmd_deploy(argparse.Namespace(verdict_id=None, no_reprobe=False))
    return 0


def cmd_matrix(args: argparse.Namespace) -> int:
    adapters_dir = ROOT / "prober" / "adapters"
    if str(adapters_dir) not in sys.path:
        sys.path.insert(0, str(adapters_dir))
    import cross_layer  # noqa: E402

    rows = cross_layer.evaluate_cross_layer_matrix(live_lab=bool(args.live_lab))
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0

    mode_label = "live lab" if args.live_lab else "lab telemetry replay"
    _section_header(f"Cross-Layer Defense Matrix  ·  {mode_label}")
    print(f"  {tui.style('Scenario', tui.DIM):<36}  {tui.style('Host', tui.DIM):<14}  {tui.style('Suricata', tui.DIM):<14}  {tui.style('Wazuh', tui.DIM)}")
    for row in rows:
        layers = row["layers"]
        h_b = tui.badge(layers["host_detector"]["verdict"])
        s_b = tui.badge(layers["suricata_nids"]["verdict"])
        w_b = tui.badge(layers["wazuh_hids"]["verdict"])
        scen_col = f"{row['scenario_id']:<26}"
        print(f"  {tui.style(scen_col, tui.WHITE)}  {h_b:<22}  {s_b:<22}  {w_b}")
        if row["blind_layers"]:
            for bl in row["blind_layers"]:
                print(f"      {tui.style('!', tui.RED)} {bl}: {tui.style(layers[bl]['detail'], tui.DIM)}")
    print()
    return 0


def cmd_providers(_args: argparse.Namespace) -> int:
    sys.path.insert(0, str(ROOT / "igm"))
    import llm_backend  # noqa: E402

    _section_header("IGM Providers")
    any_ready = False
    for name in llm_backend.AUTO_ORDER:
        ok, detail = llm_backend.check_provider_ready(name)
        any_ready = any_ready or ok
        tag = tui.badge("READY") if ok else tui.badge("UNAVAILABLE")
        print(f"  {tag}  {tui.style(f'{name:<15}', tui.WHITE)} {tui.style(detail, tui.DIM)}")
    print()
    return 0 if any_ready else 1


def cmd_status(_args: argparse.Namespace) -> int:
    sys.path.insert(0, str(ROOT / "igm"))
    import llm_backend  # noqa: E402

    report = _load_report_data()
    c = report["coverage"]

    _section_header("Defense Status")
    if c["has_scan"]:
        pct = tui.style(f"{c['attacks_caught']}/{c['attacks_total']} ({c['attack_coverage_pct']}%)", f"1;{tui.EMERALD}")
        fps = tui.style(f"{c['false_positives']}/{c['benign_total']}", tui.WHITE)
        gaps = tui.style(str(c["open_loopholes"]), f"1;{tui.RED}" if c["open_loopholes"] else f"1;{tui.EMERALD}")
        print(f"  Coverage  : {pct}   False positives: {fps}   Active loopholes: {gaps}")
    else:
        print(f"  Coverage  : {tui.style('No scan yet — run `frugal scan`', tui.DIM)}")

    ready_providers = [p for p in llm_backend.AUTO_ORDER if llm_backend.check_provider_ready(p)[0]]
    prov_str = ", ".join(ready_providers) if ready_providers else "(none ready)"
    print(f"  Providers : {tui.style(prov_str, tui.WHITE)}")

    loopholes = [p for p in report["probes"] if p["is_loophole"]]
    print()
    print(f"  {tui.style(f'Open Probe Loopholes ({len(loopholes)})', tui.WHITE_BOLD)}")
    if loopholes:
        for p in loopholes:
            pid_col = f"{p['probe_id']:<38}"
            sev_col = f"sev={p['severity']:<8}"
            print(
                f"  {tui.badge(p['display_status'])} {tui.style(pid_col, tui.WHITE)} "
                f"{tui.style(sev_col, tui.DIM)} {p['title']}"
            )
    else:
        print(f"  {tui.style('All active probes covered.', tui.EMERALD)}")

    pending = [f for f in report["findings"] if f["stage"] in ("AWAITING APPROVAL", "APPROVED (READY TO DEPLOY)")]
    if pending:
        print()
        print(f"  {tui.style(f'Pending Human Action ({len(pending)})', tui.WHITE_BOLD)}")
        for f in pending:
            vid_tag = f"({f['verdict_id']})"
            print(f"  {tui.badge(f['stage'])} {f['finding_id']}  {tui.style(vid_tag, tui.DIM)}")
            if f["stage"] == "AWAITING APPROVAL":
                print(f"      {tui.style('>', tui.EMERALD)} frugal approve {f['verdict_id']} --by <your-name> --notes \"reviewed\"")
                print(f"      {tui.style('>', tui.EMERALD)} frugal deploy {f['verdict_id']}")
            else:
                print(f"      {tui.style('>', tui.EMERALD)} frugal deploy {f['verdict_id']}")

    open_findings = [f for f in report["findings"] if f["stage"] == "OPEN LOOPHOLE"]
    if open_findings:
        print()
        print(f"  {tui.style(f'Open Findings Ready for Fix ({len(open_findings)})', tui.WHITE_BOLD)}")
        for f in open_findings:
            print(f"  {tui.badge('OPEN LOOPHOLE')} {f['finding_id']}")
            print(f"      {tui.style('>', tui.EMERALD)} frugal fix {f['finding_id']}")

    print()
    return 0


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
        entered = input("  Target path or URL: ").strip()
        return entered
    return chosen


def _run_tool_against_target(tool, target_str: str) -> tuple[int, list[str], str]:
    """Run a registered SecurityTool against a target path/URL.
    Returns (returncode, alert_lines, target_kind)."""
    exe_path, target_kind = tool.resolve_executable(ROOT)
    try:
        proc = subprocess.run(
            [sys.executable, str(exe_path), target_str],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        alerts = [ln.strip() for ln in proc.stdout.splitlines() if "ALERT:" in ln]
        return proc.returncode, alerts, target_kind
    except subprocess.TimeoutExpired:
        return -1, ["ALERT: [timeout] tool timed out after 60s"], target_kind
    except OSError as exc:
        return -1, [f"ALERT: [error] {exc}"], target_kind


def cmd_scan(args: argparse.Namespace) -> int:
    """Tool-by-tool interactive security scan with self-audit & automatic inline IGM+IEM."""
    sys.path.insert(0, str(ROOT / "tools"))
    sys.path.insert(0, str(ROOT / "prober"))
    import registry  # noqa: E402
    import run_probes  # noqa: E402

    all_tools = registry.list_tools()

    # 1. Target selection
    target_str = args.target_path
    if target_str is None and not args.tools and sys.stdin.isatty() and sys.stdout.isatty():
        picked = _pick_scan_target_interactive()
        if picked is None:
            return 0
        target_str = picked or None

    target_type = _classify_target_type(target_str)

    # 2. Tool selection (one by one via checkbox picker in TTY, or --tools flag)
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
                (target_type in t.target_types) or (target_type == "self-audit"),
            )
            for t in all_tools
        ]
        chosen_ids = tui.interactive_multiselect("Select cybersecurity tools to run", picker_items)
        if not chosen_ids:
            return 0
        selected_tools = [t for t in all_tools if t.id in chosen_ids]
    else:
        selected_tools = all_tools

    target_label = target_str or "self-audit only"
    auto_igm = not args.no_auto_igm
    provider = args.provider or "auto"

    if not args.json:
        _section_header(f"Active Security Scan  ·  {target_label}")
        mode_note = f"auto-IGM ON ({provider})" if auto_igm else "auto-IGM OFF"
        print(f"  Tools : {tui.style(', '.join(t.id for t in selected_tools), tui.WHITE)}   {tui.style(f'({mode_note})', tui.DIM)}")
        print()

    # Track existing awaiting-approval findings so we don't re-run IGM unnecessarily
    existing_report = _load_report_data()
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

        # Stage A: Run tool against the chosen target (if applicable)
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

        # Stage B: Tool self-audit probes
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
            if not tool_loopholes:
                print(f"        Self-audit probes  : {tui.badge('COVERED')} (0 tool loopholes)")
            else:
                print(f"        Self-audit probes  : {tui.badge(f'{len(tool_loopholes)} LOOPHOLE(S)')}")
                for r in tool_loopholes:
                    print(f"          {tui.style('!', tui.RED)} {r['probe_id']} — {r['title']}")

        # Stage C: Automatic inline IGM + IEM for discovered tool loopholes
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
                refreshed = _load_report_data()
                matched_f = next((x for x in refreshed["findings"] if x["finding_id"] == fid), None)
                vid = matched_f.get("verdict_id") if matched_f else None
                stage = matched_f.get("stage") if matched_f else ("failed" if fix_rc != 0 else "done")
                tool_entry["auto_igm_results"].append({"finding_id": fid, "status": stage, "verdict_id": vid})
                if vid and stage == "AWAITING APPROVAL":
                    scan_summary["pending_approvals"].append({"finding_id": fid, "verdict_id": vid})

        if not args.json:
            print()
        scan_summary["tools_run"].append(tool_entry)

    # Final unified probe snapshot + coverage report refresh (non-emitting)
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


def cmd_report(args: argparse.Namespace) -> int:
    cmd = [sys.executable, str(ROOT / "reporter" / "loophole_report.py")]
    if args.json:
        cmd.append("--json")
    if args.no_write:
        cmd.append("--no-write")
    return _run_passthrough(cmd)


def cmd_fix(args: argparse.Namespace) -> int:
    finding_id = args.finding_id
    if not finding_id:
        report = _load_report_data()
        open_items = [
            (f["finding_id"], f"{f['finding_id']}  ({f['stage']})")
            for f in report["findings"]
            if f["stage"] in ("OPEN LOOPHOLE", "CANDIDATE REJECTED")
        ]
        if not open_items:
            print("No open findings to fix. Run `frugal scan` to probe for new loopholes.")
            return 0
        finding_id = tui.interactive_select("Select finding to fix", open_items)
        if not finding_id:
            return 0

    if finding_id.endswith(".md"):
        finding_id = finding_id[:-3]
    finding_path = ROOT / "candidates" / f"{finding_id}.md"
    if not finding_path.exists():
        print(f"Error: finding not found: {finding_path}", file=sys.stderr)
        return 1

    igm_script = (
        ROOT / "igm" / "generate_candidate.py"
        if args.generator == "deterministic"
        else ROOT / "igm" / "generate_candidate_llm.py"
    )
    iem_script = ROOT / "iem" / "run_evaluation.py"

    last_verdict_path: str | None = None
    for attempt in range(1, args.max_attempts + 1):
        print(tui.style(f"==> [{finding_id}] Attempt {attempt}/{args.max_attempts}: Running IGM ({args.generator})", tui.WHITE_BOLD))
        igm_cmd = [sys.executable, str(igm_script), finding_id]
        if args.generator != "deterministic":
            if args.provider:
                igm_cmd.extend(["--provider", args.provider])
            if args.model:
                igm_cmd.extend(["--model", args.model])
            if last_verdict_path:
                igm_cmd.extend(["--previous-verdict", last_verdict_path])

        igm_res = subprocess.run(igm_cmd, cwd=str(ROOT), capture_output=True, text=True)
        if igm_res.returncode != 0:
            print(igm_res.stdout)
            print(igm_res.stderr, file=sys.stderr)
            return igm_res.returncode

        try:
            cand_meta = json.loads("\n".join(igm_res.stdout.splitlines()[1:]))
            cand_id = cand_meta["id"]
        except (json.JSONDecodeError, KeyError, IndexError) as exc:
            print(f"Failed to parse IGM output: {exc}\n{igm_res.stdout}", file=sys.stderr)
            return 1

        print(f"    Generated {tui.style(cand_id, tui.EMERALD)} via {tui.style(cand_meta.get('generated_by', args.generator), tui.DIM)}")
        cand_artifact = ROOT / cand_meta["diff_or_new_artifact"]

        print(tui.style(f"==> [{finding_id}] Running independent IEM evaluation on {cand_id}", tui.WHITE_BOLD))
        iem_res = subprocess.run(
            [sys.executable, str(iem_script), str(cand_artifact), cand_id],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        verdict_lines = [ln for ln in iem_res.stdout.splitlines() if ln.startswith("Verdict written:")]
        if not verdict_lines:
            print(iem_res.stdout)
            print(iem_res.stderr, file=sys.stderr)
            return 1

        last_verdict_path = verdict_lines[0].split("Verdict written:", 1)[1].strip()
        verdict = json.loads(Path(last_verdict_path).read_text())
        verdict_id = verdict["verdict_id"]

        if verdict["verdict"] == "approved_for_human_review":
            print()
            print(f"{tui.badge('AWAITING APPROVAL')} {cand_id} passed IEM ({verdict_id})")
            print(f"  Rationale : {cand_meta.get('rationale', '')}")
            print(f"  Artifact  : {cand_meta['diff_or_new_artifact']}")
            print()
            print("Next steps (human-in-the-loop required per ADR-005):")
            print(f"  {tui.style('>', tui.EMERALD)} frugal approve {verdict_id} --by <your-name> --notes \"reviewed\"")
            print(f"  {tui.style('>', tui.EMERALD)} frugal deploy {verdict_id}")
            if cand_meta.get("adaptive_test_proposal"):
                print(
                    f"  {tui.style('>', tui.EMERALD)} frugal promote-test {cand_meta['adaptive_test_proposal']} "
                    f"--by <your-name> --notes \"lock in regression test\""
                )
            subprocess.run([sys.executable, str(ROOT / "reporter" / "loophole_report.py")], cwd=str(ROOT), capture_output=True)
            return 0

        print(f"{tui.badge('REJECTED')} Attempt {attempt} rejected: {verdict.get('rejection_reason')} ({verdict_id})")
        for fail in verdict.get("failure_summary", []):
            print(f"    - {fail.get('test_id')}: expected_alert={fail.get('expected_must_alert')}, got={fail.get('actual_alerted')}")

    print(f"\nExhausted {args.max_attempts} attempt(s) without an IEM-approved candidate.")
    return 1


def cmd_cycle(args: argparse.Namespace) -> int:
    cmd = [sys.executable, str(ROOT / "orchestrator" / "run_cycle.py")]
    if args.probe:
        cmd.append("--probe")
    if args.generator:
        cmd.extend(["--generator", args.generator])
    if args.provider:
        cmd.extend(["--provider", args.provider])
    if args.max_attempts:
        cmd.extend(["--max-attempts", str(args.max_attempts)])
    return _run_passthrough(cmd)


def cmd_approve(args: argparse.Namespace) -> int:
    verdict_id = args.verdict_id
    if not verdict_id:
        report = _load_report_data()
        awaiting = [
            (f["verdict_id"], f"{f['verdict_id']}  <- {f['finding_id']} ({f['candidate_id']})")
            for f in report["findings"]
            if f["stage"] == "AWAITING APPROVAL" and f.get("verdict_id")
        ]
        if not awaiting:
            print("No verdicts awaiting approval.")
            return 0
        verdict_id = tui.interactive_select("Select verdict to approve", awaiting)
        if not verdict_id:
            return 0

    approver = args.by or getpass.getuser()
    notes = args.notes
    if not args.by and sys.stdin.isatty():
        entered_by = input(f"Approver [{approver}]: ").strip()
        if entered_by:
            approver = entered_by
        if not notes:
            notes = input("Review notes: ").strip()

    cmd = [
        sys.executable,
        str(ROOT / "deploy_actor" / "human_approval.py"),
        verdict_id,
        "--by", approver,
        "--notes", notes,
    ]
    return _run_passthrough(cmd)


def cmd_deploy(args: argparse.Namespace) -> int:
    verdict_id = args.verdict_id
    if not verdict_id:
        report = _load_report_data()
        ready = [
            (f["verdict_id"], f"{f['verdict_id']}  <- {f['finding_id']} (approved by {f.get('approved_by')})")
            for f in report["findings"]
            if f["stage"] == "APPROVED (READY TO DEPLOY)" and f.get("verdict_id")
        ]
        if not ready:
            print("No approved verdicts ready to deploy.")
            return 0
        verdict_id = tui.interactive_select("Select approved verdict to deploy", ready)
        if not verdict_id:
            return 0

    rc = _run_passthrough([sys.executable, str(ROOT / "deploy_actor" / "deploy.py"), verdict_id])
    if rc != 0:
        return rc
    if not args.no_reprobe:
        print()
        _run_passthrough([sys.executable, str(ROOT / "prober" / "run_probes.py"), "--no-emit"])
        print()
        _run_passthrough([sys.executable, str(ROOT / "reporter" / "loophole_report.py")])
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    rc = _run_passthrough([sys.executable, str(ROOT / "deploy_actor" / "rollback.py"), args.deploy_id])
    if rc == 0 and not args.no_reprobe:
        print()
        _run_passthrough([sys.executable, str(ROOT / "prober" / "run_probes.py"), "--no-emit"])
    return rc


def cmd_promote_test(args: argparse.Namespace) -> int:
    cmd = [
        sys.executable,
        str(ROOT / "deploy_actor" / "approve_adaptive_test.py"),
        str(args.source),
        "--by", args.by,
        "--notes", args.notes,
    ]
    return _run_passthrough(cmd)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frugal",
        description="Frugal — Active Loophole Discovery & Self-Learning Defensive CLI.",
    )
    sub = parser.add_subparsers(dest="command")

    p_status = sub.add_parser("status", help="Show coverage, open loopholes, pending approvals, and ready providers.")
    p_status.set_defaults(func=cmd_status)

    p_prov = sub.add_parser("providers", help="Check readiness of subscribed CLI agents (claude, codex, agy, anthropic_api).")
    p_prov.set_defaults(func=cmd_providers)

    p_mat = sub.add_parser("matrix", help="Show Cross-Layer Defense Matrix (Host Detector vs Suricata NIDS vs Wazuh HIDS).")
    p_mat.add_argument("--live-lab", action="store_true", help="Query live Docker Suricata/Wazuh telemetry instead of lab replay fixtures.")
    p_mat.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_mat.set_defaults(func=cmd_matrix)

    p_scan = sub.add_parser("scan", help="Interactive tool-by-tool security scan with self-audit & auto-IGM.")
    p_scan.add_argument("--target", dest="target_path", default=None, help="Target directory, file, or URL to scan.")
    p_scan.add_argument("--tools", default=None, help="Comma-separated tool IDs (or 'all'). Interactive picker if omitted.")
    p_scan.add_argument("--provider", default="auto", help="LLM provider for auto-IGM: auto|claude|codex|agy|anthropic_api.")
    p_scan.add_argument("--no-auto-igm", action="store_true", help="Skip automatic inline IGM+IEM when tool loopholes are found.")
    p_scan.add_argument("--no-emit", action="store_true", help="Do not write FINDING-*.md files.")
    p_scan.add_argument("--json", action="store_true", help="Output raw JSON summary.")
    p_scan.set_defaults(func=cmd_scan)

    p_rep = sub.add_parser("report", help="Print and save the full loophole & defense coverage report.")
    p_rep.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_rep.add_argument("--no-write", action="store_true", help="Skip writing reports/loophole_summary.*.")
    p_rep.set_defaults(func=cmd_report)

    p_fix = sub.add_parser("fix", help="Generate and evaluate a fix for one finding (interactive picker if omitted).")
    p_fix.add_argument("finding_id", nargs="?", default=None, help="Finding ID under candidates/ (optional in TTY).")
    p_fix.add_argument("--generator", choices=("llm", "deterministic"), default="llm")
    p_fix.add_argument("--provider", default="auto", help="auto|claude|codex|agy|anthropic_api")
    p_fix.add_argument("--model", default=None, help="Optional model override.")
    p_fix.add_argument("--max-attempts", type=int, default=3, help="Max IGM retry attempts on IEM rejection.")
    p_fix.set_defaults(func=cmd_fix)

    p_cyc = sub.add_parser("cycle", help="Run one orchestrator pass across all findings.")
    p_cyc.add_argument("--probe", action="store_true", help="Run prober before advancing jobs.")
    p_cyc.add_argument("--generator", choices=("llm", "deterministic"), default=None)
    p_cyc.add_argument("--provider", default=None, help="auto|claude|codex|agy|anthropic_api")
    p_cyc.add_argument("--max-attempts", type=int, default=3)
    p_cyc.set_defaults(func=cmd_cycle)

    p_app = sub.add_parser("approve", help="Record human approval for an IEM-approved verdict (picker if omitted).")
    p_app.add_argument("verdict_id", nargs="?", default=None, help="Verdict ID (optional in TTY).")
    p_app.add_argument("--by", default=None, help="Human reviewer name.")
    p_app.add_argument("--notes", default="", help="Review notes.")
    p_app.set_defaults(func=cmd_approve)

    p_dep = sub.add_parser("deploy", help="Deploy an approved verdict to live.py and re-probe (picker if omitted).")
    p_dep.add_argument("verdict_id", nargs="?", default=None, help="Verdict ID (optional in TTY).")
    p_dep.add_argument("--no-reprobe", action="store_true", help="Skip automatic post-deploy re-probe.")
    p_dep.set_defaults(func=cmd_deploy)

    p_rb = sub.add_parser("rollback", help="Roll back a deployment from version_ledger.jsonl.")
    p_rb.add_argument("deploy_id", help="Deploy ID (e.g. DEPLOY-...).")
    p_rb.add_argument("--no-reprobe", action="store_true", help="Skip automatic post-rollback re-probe.")
    p_rb.set_defaults(func=cmd_rollback)

    p_pt = sub.add_parser("promote-test", help="Promote a human-reviewed probe or proposal into benchmarks/adaptive/.")
    p_pt.add_argument("source", type=Path, help="Path to probe JSON or adaptive_test_proposal.json.")
    p_pt.add_argument("--by", required=True, help="Human reviewer name.")
    p_pt.add_argument("--notes", default="", help="Approval notes.")
    p_pt.set_defaults(func=cmd_promote_test)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        return cmd_home(parser)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
