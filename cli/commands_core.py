"""Core operational CLI subcommands (status, providers, matrix, fix, deploy, etc.)."""
from __future__ import annotations

import argparse
import getpass
import json
import subprocess
import sys
from pathlib import Path

import config
import frugal_tui as tui

from .common import ROOT, load_report_data, load_v1_runtime_summary, run_passthrough, section_header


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
    section_header(f"Cross-Layer Defense Matrix  ·  {mode_label}")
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
    igm_dir = str(ROOT / "igm")
    if igm_dir not in sys.path:
        sys.path.insert(0, igm_dir)
    import llm_backend  # noqa: E402

    section_header("IGM Providers")
    any_ready = False
    for name in llm_backend.AUTO_ORDER:
        ok, detail = llm_backend.check_provider_ready(name)
        any_ready = any_ready or ok
        tag = tui.badge("READY") if ok else tui.badge("UNAVAILABLE")
        print(f"  {tag}  {tui.style(f'{name:<15}', tui.WHITE)} {tui.style(detail, tui.DIM)}")
    print()
    return 0 if any_ready else 1


def cmd_status(_args: argparse.Namespace) -> int:
    igm_dir = str(ROOT / "igm")
    if igm_dir not in sys.path:
        sys.path.insert(0, igm_dir)
    import llm_backend  # noqa: E402

    report = load_report_data()
    c = report["coverage"]

    section_header("Defense Status")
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

    v1 = load_v1_runtime_summary()
    if v1["scope_configured"]:
        scope_str = f"{v1['scope_hosts']} host(s), {v1['scope_cidrs']} CIDR(s), {v1['scope_urls']} URL(s)"
    else:
        scope_str = "unconfigured (fail-closed — run `frugal target set`)"
    sev = v1["open_incidents_by_severity"]
    inc_str = (
        f"{v1['open_incidents_total']} open "
        f"(C:{sev['critical']} H:{sev['high']} M:{sev['medium']} L:{sev['low']} I:{sev['info']})"
    )
    print(f"  Scope     : {tui.style(scope_str, tui.WHITE)}")
    print(f"  Incidents : {tui.style(inc_str, tui.WHITE)}   Arsenal: {v1['arsenal_total']} active   Upgrades: {len(v1['open_upgrade_requests'])} open")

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


def cmd_report(args: argparse.Namespace) -> int:
    target_url = getattr(args, "target_url", None) or getattr(args, "domain", None)
    if target_url or getattr(args, "security", False) or getattr(args, "snapshot", False):
        from reporter import security_report  # noqa: E402

        rep_dir = Path(args.report_dir) if getattr(args, "report_dir", None) else config.REPORT_DIR
        ledger_path = Path(args.ledger) if getattr(args, "ledger", None) else config.INCIDENTS_LEDGER_FILE
        scope_path = Path(args.scope_file) if getattr(args, "scope_file", None) else config.SCOPE_FILE
        rep = security_report.generate_domain_security_report(
            target_url,
            ledger_path=ledger_path,
            scope_path=scope_path,
            report_dir=rep_dir,
            snapshot=bool(getattr(args, "snapshot", False)),
        )
        if getattr(args, "json", False):
            out = {k: (str(v) if isinstance(v, Path) else v) for k, v in rep.items()}
            print(json.dumps(out, indent=2))
            return 0
        sev = rep.get("severity_counts") or {}
        print(rep["path"])
        if rep.get("snapshot_path"):
            print(f"Snapshot: {rep['snapshot_path']}")
        print(
            f"Summary ({rep['domain']}): {rep['open_count']} open "
            f"(CRIT:{sev.get('critical', 0)} HIGH:{sev.get('high', 0)} "
            f"MED:{sev.get('medium', 0)} LOW:{sev.get('low', 0)}) · "
            f"{rep['mitigated_count']} mitigated"
        )
        return 0

    cmd = [sys.executable, str(ROOT / "reporter" / "loophole_report.py")]
    if args.json:
        cmd.append("--json")
    if args.no_write:
        cmd.append("--no-write")
    rc = run_passthrough(cmd)
    if rc == 0 and not args.json and not args.no_write and config.REPORT_AUTO_WRITE:
        try:
            from reporter import security_report  # noqa: E402

            rep_dir = Path(args.report_dir) if getattr(args, "report_dir", None) else config.REPORT_DIR
            rep = security_report.generate_domain_security_report(report_dir=rep_dir)
            print(f"Domain security report: {rep['path']}")
        except Exception:
            pass
    return rc


def cmd_fix(args: argparse.Namespace) -> int:
    finding_id = args.finding_id
    if not finding_id:
        report = load_report_data()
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
    return run_passthrough(cmd)


def cmd_approve(args: argparse.Namespace) -> int:
    verdict_id = args.verdict_id
    if not verdict_id:
        report = load_report_data()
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
    return run_passthrough(cmd)


def cmd_deploy(args: argparse.Namespace) -> int:
    verdict_id = args.verdict_id
    if not verdict_id:
        report = load_report_data()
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

    rc = run_passthrough([sys.executable, str(ROOT / "deploy_actor" / "deploy.py"), verdict_id])
    if rc != 0:
        return rc
    if not args.no_reprobe:
        print()
        run_passthrough([sys.executable, str(ROOT / "prober" / "run_probes.py"), "--no-emit"])
        print()
        run_passthrough([sys.executable, str(ROOT / "reporter" / "loophole_report.py")])
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    rc = run_passthrough([sys.executable, str(ROOT / "deploy_actor" / "rollback.py"), args.deploy_id])
    if rc == 0 and not args.no_reprobe:
        print()
        run_passthrough([sys.executable, str(ROOT / "prober" / "run_probes.py"), "--no-emit"])
    return rc


def cmd_promote_test(args: argparse.Namespace) -> int:
    cmd = [
        sys.executable,
        str(ROOT / "deploy_actor" / "approve_adaptive_test.py"),
        str(args.source),
        "--by", args.by,
        "--notes", args.notes,
    ]
    return run_passthrough(cmd)
