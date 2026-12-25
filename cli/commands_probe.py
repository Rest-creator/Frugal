"""`frugal probe` subcommands (once, start, status) for continuous adversarial probing."""
from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path

import config
import frugal_tui as tui
from reporter.jsonl_log import append_jsonl_rotated

from .common import ROOT, section_header


def _make_tool_event_emitters(run_id: str, events_path: Path = config.TOOL_EVENTS_FILE):
    """Build `on_event`/`on_telemetry` callbacks that append each line to
    `events_path` as it happens (with size-based rotation), so a web UI
    tailing the file sees per-tool progress live, during the pass, rather
    than only the final aggregate outcome once the whole pass has finished."""
    events_path.parent.mkdir(parents=True, exist_ok=True)

    def _append(record: dict) -> None:
        record = {"run_id": run_id, "ts": time.time(), **record}
        try:
            append_jsonl_rotated(
                events_path,
                record,
                max_bytes=config.TOOL_EVENTS_MAX_BYTES,
                backup_count=config.TOOL_EVENTS_BACKUP_COUNT,
            )
        except OSError:
            pass

    def on_event(text: str) -> None:
        _append({"kind": "log", "text": text})

    def on_telemetry(payload: dict) -> None:
        _append(dict(payload))

    def on_line(tool_id: str, text: str) -> None:
        _append({"kind": "tool_stdout", "tool_id": tool_id, "text": text})

    return on_event, on_telemetry, on_line


def _load_open_upgrade_requests(candidates_dir: Path = config.CANDIDATES_DIR) -> list[dict]:
    if not candidates_dir.exists():
        return []
    out: list[dict] = []
    for p in sorted(candidates_dir.glob("UPGRADE_REQUEST-*.json")):
        try:
            data = json.loads(p.read_text())
            if isinstance(data, dict) and data.get("status", "open") == "open":
                out.append(data)
        except (OSError, json.JSONDecodeError):
            continue
    return out


def _print_pass_outcome(outcome: dict) -> None:
    if outcome.get("circuit_open") and "result" not in outcome:
        print(f"  {tui.badge('CIRCUIT OPEN')} {outcome.get('error')}")
        return
    if "result" not in outcome:
        print(f"  {tui.badge('ERROR')} {outcome.get('error')}")
        return

    res = outcome["result"]
    angle = (outcome.get("angle") or {}).get("angle_name", "-")
    st = outcome.get("state") or {}
    if res.get("blocked"):
        print(f"  {tui.badge('BLOCKED')} {res.get('error')}")
        return

    inc = res.get("incidents") or {}
    created = len(inc.get("created") or [])
    updated = len(inc.get("updated") or [])
    mitigated = len(res.get("mitigated") or [])
    upgrades = res.get("upgrade_requests") or []

    status_tag = tui.badge("CIRCUIT TRIPPED") if outcome.get("circuit_open") else tui.badge("PASS")
    print(
        f"  {status_tag} pass #{st.get('pass_count', '?')}  item={tui.style(str(res.get('item_id')), tui.WHITE)}  "
        f"angle={tui.style(angle, tui.DIM)}  target={res.get('target')}"
    )
    print(
        f"         incidents: +{created} new, {updated} updated, {mitigated} mitigated  |  "
        f"upgrade_requests: {len(upgrades)}"
    )
    for u in upgrades:
        print(f"         {tui.style('!', tui.AMBER)} {u['request_id']} ({u['friction_type']}) [{u['action']}]")
    if outcome.get("circuit_open"):
        print(f"         {tui.style('Circuit tripped:', tui.RED)} {st.get('circuit_reason')}")


def cmd_probe_once(args: argparse.Namespace) -> int:
    orch_dir = str(ROOT / "orchestrator")
    if orch_dir not in sys.path:
        sys.path.insert(0, orch_dir)
    import probe_loop  # noqa: E402

    state_path = Path(args.state_file) if args.state_file else config.PROBE_STATE_FILE
    scope_path = Path(args.scope_file) if args.scope_file else config.SCOPE_FILE
    ledger_path = Path(args.ledger) if args.ledger else config.INCIDENTS_LEDGER_FILE

    run_id = uuid.uuid4().hex[:12]
    on_event, on_telemetry, on_line = _make_tool_event_emitters(run_id)

    outcome = probe_loop.run_probe_pass(
        target=args.target,
        item_id=args.item,
        state_path=state_path,
        scope_path=scope_path,
        ledger_path=ledger_path,
        reset_breaker=bool(getattr(args, "reset_breaker", False)),
        on_event=on_event,
        on_telemetry=on_telemetry,
        on_line=on_line,
        run_id=run_id,
    )
    outcome["tool_events_run_id"] = run_id
    if args.json:
        print(json.dumps(outcome, indent=2))
        return 0 if outcome.get("ok") else 1

    section_header("Adversarial Probe Pass")
    _print_pass_outcome(outcome)
    print()
    return 0 if outcome.get("ok") else 1


def cmd_probe_start(args: argparse.Namespace) -> int:
    orch_dir = str(ROOT / "orchestrator")
    if orch_dir not in sys.path:
        sys.path.insert(0, orch_dir)
    import probe_loop  # noqa: E402

    state_path = Path(args.state_file) if args.state_file else config.PROBE_STATE_FILE
    scope_path = Path(args.scope_file) if args.scope_file else config.SCOPE_FILE

    section_header(f"Continuous Adversarial Probing  ·  interval={args.interval}s")
    print(f"  {tui.style('Press Ctrl+C to stop cleanly.', tui.DIM)}")
    print()

    outcomes = probe_loop.run_continuous_loop(
        target=args.target,
        interval_s=args.interval,
        max_passes=args.max_passes,
        state_path=state_path,
        scope_path=scope_path,
        on_pass=_print_pass_outcome,
    )
    print(f"\n  Completed {len(outcomes)} pass(es).")
    return 0 if outcomes and outcomes[-1].get("ok") else (0 if not outcomes else 1)


def cmd_probe_status(args: argparse.Namespace) -> int:
    orch_dir = str(ROOT / "orchestrator")
    if orch_dir not in sys.path:
        sys.path.insert(0, orch_dir)
    import probe_loop  # noqa: E402

    state_path = Path(args.state_file) if args.state_file else config.PROBE_STATE_FILE
    candidates_dir = Path(args.candidates_dir) if args.candidates_dir else config.CANDIDATES_DIR

    if args.reset_breaker:
        state = probe_loop.reset_circuit_breaker(state_path=state_path)
    else:
        state = probe_loop.load_probe_state(state_path=state_path)

    upgrades = _load_open_upgrade_requests(candidates_dir=candidates_dir)

    if args.json:
        print(json.dumps({"state": state, "open_upgrade_requests": upgrades}, indent=2))
        return 0

    section_header("Continuous Probe Status")
    cb_badge = tui.badge("CIRCUIT OPEN") if state.get("circuit_open") else tui.badge("HEALTHY")
    print(f"  Circuit breaker : {cb_badge}  {tui.style(str(state.get('circuit_reason') or 'closed'), tui.DIM)}")
    print(f"  Passes run      : {state.get('pass_count', 0)}   Last pass: {state.get('last_pass_at') or '-'}")
    print(f"  Last target     : {state.get('last_target') or '-'}   Item: {state.get('last_item_id') or '-'}   Angle: {state.get('last_angle') or '-'}")
    print(f"  Open upgrades   : {len(upgrades)}")
    for u in upgrades:
        print(f"    - {u['request_id']} [{u['friction_type']}] ({u['suggested_upgrade_kind']}) on {u['target']}")
    print()
    return 0


def cmd_upgrades(args: argparse.Namespace) -> int:
    """List pending UPGRADE_REQUEST items or trigger IGM + 4-gate IEM evaluation."""
    candidates_dir = Path(args.candidates_dir) if args.candidates_dir else config.CANDIDATES_DIR
    upgrades = _load_open_upgrade_requests(candidates_dir=candidates_dir)

    if not args.eval_request:
        if args.json:
            print(json.dumps(upgrades, indent=2))
            return 0
        section_header(f"Pending Arsenal Upgrade Requests  ·  {len(upgrades)} open")
        if not upgrades:
            print(f"  {tui.style('No open UPGRADE_REQUEST items.', tui.DIM)}")
            print()
            return 0
        for u in upgrades:
            print(f"  {tui.badge(u['friction_type'].upper())} {tui.style(u['request_id'], tui.WHITE)}  kind={u['suggested_upgrade_kind']}  target={u['target']}")
            print(f"      {tui.style(u.get('evidence_summary', ''), tui.DIM)}")
            print(f"      {tui.style('>', tui.EMERALD)} frugal upgrades --eval {u['request_id']}")
        print()
        return 0

    req_id = args.eval_request[:-5] if args.eval_request.endswith(".json") else args.eval_request
    igm_cmd = [sys.executable, str(ROOT / "igm" / "generate_upgrade.py"), req_id]
    if args.deterministic:
        igm_cmd.append("--deterministic")
    elif args.provider:
        igm_cmd.extend(["--provider", args.provider])

    import subprocess
    igm_res = subprocess.run(igm_cmd, cwd=str(ROOT), capture_output=True, text=True)
    if igm_res.returncode != 0:
        print(igm_res.stdout)
        print(igm_res.stderr, file=sys.stderr)
        return igm_res.returncode

    cand_meta = json.loads("\n".join(igm_res.stdout.splitlines()[1:]))
    cand_id = cand_meta["id"]
    cand_artifact = ROOT / cand_meta["diff_or_new_artifact"]

    iem_res = subprocess.run(
        [sys.executable, str(ROOT / "iem" / "run_evaluation.py"), str(cand_artifact), cand_id],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    verdict_lines = [ln for ln in iem_res.stdout.splitlines() if ln.startswith("Verdict written:")]
    if not verdict_lines:
        print(iem_res.stdout)
        print(iem_res.stderr, file=sys.stderr)
        return 1

    verdict_path = Path(verdict_lines[0].split("Verdict written:", 1)[1].strip())
    verdict = json.loads(verdict_path.read_text())
    if args.json:
        print(json.dumps({"candidate": cand_meta, "verdict": verdict}, indent=2))
        return 0 if verdict["verdict"] == "approved_for_human_review" else 1

    section_header(f"Arsenal Upgrade Evaluation  ·  {cand_id}")
    print(f"  Verdict   : {tui.badge(verdict['verdict'].upper())} ({verdict['verdict_id']})")
    print(f"  Kind      : {cand_meta['candidate_kind']} -> {cand_meta['target_arsenal_id']}")
    print(f"  Rationale : {cand_meta.get('rationale', '')}")
    for g in verdict.get("benchmark_results", []):
        tag = tui.badge("PASS") if g["pass"] else tui.badge("FAIL")
        print(f"  {tag}  {g['test_id']}: {g['evidence_ref']}")
    if verdict["verdict"] == "approved_for_human_review":
        print()
        print("  Next steps (ADR-005 human approval required):")
        print(f"    {tui.style('>', tui.EMERALD)} frugal approve {verdict['verdict_id']} --by <your-name> --notes \"reviewed\"")
        print(f"    {tui.style('>', tui.EMERALD)} frugal deploy {verdict['verdict_id']}")
    print()
    return 0 if verdict["verdict"] == "approved_for_human_review" else 1


def cmd_igm_status(args: argparse.Namespace) -> int:
    """Explicit `frugal igm status` wrapper (keeps IGM noise out of scan/verify)."""
    ns = argparse.Namespace(
        eval_request=None,
        deterministic=False,
        provider="auto",
        candidates_dir=getattr(args, "candidates_dir", None),
        json=bool(getattr(args, "json", False)),
    )
    return cmd_upgrades(ns)


def cmd_igm_eval(args: argparse.Namespace) -> int:
    """Explicit `frugal igm eval [<request_id>]` wrapper."""
    candidates_dir = Path(args.candidates_dir) if getattr(args, "candidates_dir", None) else config.CANDIDATES_DIR
    req_id = getattr(args, "request_id", None)
    if not req_id:
        upgrades = _load_open_upgrade_requests(candidates_dir=candidates_dir)
        if not upgrades:
            if getattr(args, "json", False):
                print(json.dumps({"ok": True, "message": "No open UPGRADE_REQUEST items to evaluate."}, indent=2))
            else:
                print("No open UPGRADE_REQUEST items to evaluate.")
            return 0
        req_id = upgrades[0]["request_id"]
    ns = argparse.Namespace(
        eval_request=req_id,
        deterministic=bool(getattr(args, "deterministic", False)),
        provider=getattr(args, "provider", "auto"),
        candidates_dir=str(candidates_dir),
        json=bool(getattr(args, "json", False)),
    )
    return cmd_upgrades(ns)
