"""Slash-command parser & executor for Frugal's btop-style TUI.

Routes every `/command` cleanly into Frugal's Phase 1–3 backend modules
without writing raw stdout over the `curses` screen. Returns structured
`CommandResult` objects so the TUI updates its event ring-buffer and modals.
"""
from __future__ import annotations

import getpass
import json
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from igm import generate_upgrade  # noqa: E402
from orchestrator import probe_loop  # noqa: E402
from reporter import incident_ledger  # noqa: E402

from .widgets import SLASH_SPEC, format_gate_bar


@dataclass
class CommandResult:
    ok: bool = True
    summary: str = ""
    modal_title: str | None = None
    modal_lines: list[str] = field(default_factory=list)
    should_quit: bool = False
    verdict: dict | None = None


@dataclass
class TuiContext:
    scope_path: Path = config.SCOPE_FILE
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE
    probe_state_path: Path = config.PROBE_STATE_FILE
    orchestrator_state_path: Path = config.ORCHESTRATOR_STATE_FILE
    candidates_dir: Path = config.CANDIDATES_DIR
    verdicts_dir: Path = config.VERDICTS_DIR
    approvals_dir: Path = config.APPROVALS_DIR
    backups_dir: Path = config.BACKUPS_DIR
    deploy_ledger_path: Path = config.DEPLOY_LEDGER_FILE
    arsenal_default_dir: Path = config.ARSENAL_DEFAULT_DIR
    arsenal_live_dir: Path = config.ARSENAL_LIVE_DIR
    report_dir: Path | None = None
    latencies: list[int] = field(default_factory=list)
    pass_outcomes: dict[str, int] = field(default_factory=lambda: {"clean": 0, "incident": 0, "friction": 0, "error": 0})
    selected_verdict: dict | None = None
    active_arsenal_id: str | None = None
    active_step_label: str = ""
    phase: str = "idle"
    phase_started_at: float | None = None
    phase_subtitle: str = ""
    on_event: Callable[[str], None] | None = None
    on_step: Callable[[str, str], None] | None = None
    on_telemetry: Callable[[dict], None] | None = None
    on_gate: Callable[[int, str, str, str], None] | None = None
    start_bg_prober: Callable[[int, str | None], str] | None = None
    stop_bg_prober: Callable[[], str] | None = None
    probe_executor: Callable | None = None


def check_iem_integrity() -> tuple[bool, int]:
    if str(ROOT / "iem") not in sys.path:
        sys.path.insert(0, str(ROOT / "iem"))
    import integrity_check  # noqa: E402

    ok, _ = integrity_check.check()
    try:
        n = len(json.loads(config.PROTECTED_MANIFEST_FILE.read_text()).get("files", {}))
    except (OSError, json.JSONDecodeError):
        n = 0
    return ok, n


def record_outcome_metrics(ctx: TuiContext, outcome: dict) -> tuple[int, str]:
    res = outcome.get("result") or {}
    health = res.get("health_events") or []
    avg_ms = int(sum(int(h.get("latency_ms", 0)) for h in health) / len(health)) if health else 0
    ctx.latencies.append(avg_ms)
    ctx.latencies[:] = ctx.latencies[-120:]

    if not outcome.get("ok") or res.get("blocked"):
        kind = "error"
    elif res.get("upgrade_requests"):
        kind = "friction"
    elif (res.get("incidents") or {}).get("created") or (res.get("incidents") or {}).get("reopened"):
        kind = "incident"
    else:
        kind = "clean"
    ctx.pass_outcomes[kind] = ctx.pass_outcomes.get(kind, 0) + 1
    return avg_ms, kind


def _handle_target(args: list[str], ctx: TuiContext) -> CommandResult:
    sub = args[0].lower() if args else "show"
    if sub == "show":
        pol = scope.load_scope(ctx.scope_path)
        if not pol:
            return CommandResult(True, "Scope unconfigured (fail-closed). Use `/target set <url_or_host>`.", "Target Scope", ["No scope.json configured (fail-closed)."])
        return CommandResult(True, "Displayed target scope policy.", "Target Scope Policy", json.dumps(pol, indent=2).splitlines())
    if sub == "set" and len(args) >= 2:
        raw = args[1]
        pol = scope.load_scope(ctx.scope_path) or scope.default_policy()
        key = "allowlisted_urls" if raw.startswith(("http://", "https://")) else ("allowlisted_cidrs" if "/" in raw else "allowlisted_hosts")
        if raw not in pol[key]:
            pol[key].append(raw)
        try:
            saved = scope.save_scope(pol, scope_path=ctx.scope_path)
        except ValueError as exc:
            return CommandResult(False, f"Invalid scope: {exc}")
        return CommandResult(True, f"Scope updated ({saved.name}): added '{raw}'.")
    if sub == "verify" and len(args) >= 2:
        ok, reason = scope.validate_target(args[1], scope_path=ctx.scope_path)
        return CommandResult(ok, f"{'ALLOWED' if ok else 'BLOCKED'}: {args[1]} — {reason}")
    return CommandResult(False, "Usage: /target [show | set <url/host/cidr> | verify <target>]")


def _handle_probe(args: list[str], ctx: TuiContext) -> CommandResult:
    sub = args[0].lower() if args else "status"
    if sub == "once":
        reset_cb = "--reset-breaker" in args[1:]
        pos_args = [a for a in args[1:] if a != "--reset-breaker"]
        target = pos_args[0] if pos_args else None
        outcome = probe_loop.run_probe_pass(
            target=target, state_path=ctx.probe_state_path, scope_path=ctx.scope_path,
            default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir,
            ledger_path=ctx.ledger_path, candidates_dir=ctx.candidates_dir,
            executor=ctx.probe_executor, on_event=ctx.on_event, on_step=ctx.on_step,
            on_telemetry=ctx.on_telemetry, reset_breaker=reset_cb,
        )
        avg_ms, kind = record_outcome_metrics(ctx, outcome)
        if not outcome.get("ok") and outcome.get("error"):
            return CommandResult(False, str(outcome["error"]))
        res = outcome.get("result") or {}
        if res.get("blocked"):
            return CommandResult(False, str(res.get("error")))
        st = outcome.get("state") or {}
        return CommandResult(True, f"Pass #{st.get('pass_count', '?')} ({res.get('item_id')} · {st.get('last_angle')}) · {avg_ms}ms · {kind}")
    if sub == "start":
        interval = int(args[1]) if len(args) > 1 and args[1].isdigit() else 10
        msg = ctx.start_bg_prober(interval, None) if ctx.start_bg_prober else "Background prober unavailable."
        return CommandResult(True, msg)
    if sub == "stop":
        msg = ctx.stop_bg_prober() if ctx.stop_bg_prober else "Background prober not running."
        return CommandResult(True, msg)
    if sub == "reset-breaker":
        probe_loop.reset_circuit_breaker(state_path=ctx.probe_state_path)
        return CommandResult(True, "Circuit breaker reset to CLOSED.")
    st = probe_loop.load_probe_state(ctx.probe_state_path)
    return CommandResult(True, f"Passes={st['pass_count']} Circuit={'OPEN' if st['circuit_open'] else 'CLOSED'} Last={st['last_item_id'] or '-'}")


def _handle_incidents(args: list[str], ctx: TuiContext) -> CommandResult:
    arg = args[0] if args else "open"
    all_incs = incident_ledger.query_incidents(ledger_path=ctx.ledger_path)
    if arg.upper().startswith("INC-"):
        hit = next((i for i in all_incs if i["incident_id"].upper() == arg.upper()), None)
        if not hit:
            return CommandResult(False, f"Incident not found: {arg}")
        return CommandResult(True, f"Inspecting {hit['incident_id']}", f"Incident {hit['incident_id']}", json.dumps(hit, indent=2).splitlines())
    rows = incident_ledger.query_incidents(status=None if arg == "all" else arg, ledger_path=ctx.ledger_path)
    lines = [f"{r['incident_id']} [{r['severity'].upper()}] ({r['status']}) x{r.get('occurrence_count', 1)} {r['title']}" for r in rows] or [f"No incidents matching '{arg}'."]
    return CommandResult(True, f"{len(rows)} incident(s) ({arg}).", f"Incidents ({arg})", lines)


def _handle_arsenal(args: list[str], ctx: TuiContext) -> CommandResult:
    if args and args[0] == "show" and len(args) >= 2:
        item = arsenal_registry.get_arsenal_item(args[1], default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir)
        if not item:
            return CommandResult(False, f"Arsenal item not found: {args[1]}")
        return CommandResult(True, f"Showing arsenal item {item['id']}", f"Arsenal: {item['id']}", json.dumps(item, indent=2).splitlines())
    items = arsenal_registry.list_arsenal(default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir)
    lines = [f"{i['id']:<28} {i['kind']:<8} {i['source']:<9} {i['angle_summary']}" for i in items]
    return CommandResult(True, f"{len(items)} active arsenal item(s).", "Active Probing Arsenal", lines)


def _handle_upgrades(args: list[str], ctx: TuiContext) -> CommandResult:
    sub = args[0].lower() if args else "list"
    if sub == "list":
        reqs = sorted(ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json")) if ctx.candidates_dir.exists() else []
        lines = []
        for p in reqs:
            d = json.loads(p.read_text())
            lines.append(f"{d['request_id']} [{d['friction_type']}] kind={d['suggested_upgrade_kind']} target={d['target']}")
        return CommandResult(True, f"{len(lines)} pending upgrade request(s).", "Pending Upgrade Requests", lines or ["No pending upgrade requests."])
    if sub == "inspect" and len(args) >= 2:
        vp = ctx.verdicts_dir / f"{args[1]}.json"
        if not vp.exists():
            return CommandResult(False, f"Verdict not found: {args[1]}")
        v = json.loads(vp.read_text())
        ctx.selected_verdict = v
        lines = [format_gate_bar(v, 76), ""] + json.dumps(v, indent=2).splitlines()
        return CommandResult(True, f"Inspecting {args[1]}", f"Verdict {args[1]}", lines, verdict=v)
    if sub == "eval" and len(args) >= 2:
        req_id, det = args[1], "--deterministic" in args[2:]
        if str(ROOT / "iem") not in sys.path:
            sys.path.insert(0, str(ROOT / "iem"))
        import run_evaluation  # noqa: E402

        try:
            ctx.phase = "igm"
            ctx.phase_subtitle = f"IGM -> {req_id}"
            if ctx.on_event:
                ctx.on_event(f"▶ IGM synthesizing upgrade for {req_id}...")
            meta, out_dir = generate_upgrade.generate_upgrade_candidate(
                req_id, deterministic=det, candidates_dir=ctx.candidates_dir,
                scope_path=ctx.scope_path, default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir,
            )
            ctx.phase = "iem"
            ctx.phase_subtitle = f"IEM 4-gate -> {meta['id']}"
            if ctx.on_event:
                ctx.on_event(f"▶ IEM 4-gate evaluating {meta['id']}...")
            verdict, _ = run_evaluation.evaluate_candidate(
                out_dir / meta["artifact_filename"],
                candidate_id=meta["id"],
                verdicts_dir=ctx.verdicts_dir,
                on_gate=ctx.on_gate,
            )
        except Exception as exc:
            return CommandResult(False, f"Upgrade eval failed: {exc}")
        ctx.selected_verdict = verdict
        lines = [
            f"Candidate : {meta['id']} ({meta['candidate_kind']} -> {meta['target_arsenal_id']})",
            f"Verdict   : {verdict['verdict']} ({verdict['verdict_id']})",
            f"Pipeline  : {format_gate_bar(verdict, 72)}",
            f"Rationale : {meta.get('rationale', '')}",
            "",
            f"Next: /approve {verdict['verdict_id']} \"reviewed\"  ->  /deploy {verdict['verdict_id']}",
        ]
        return CommandResult(verdict["verdict"] == "approved_for_human_review", f"Evaluated {meta['id']} -> {verdict['verdict']} ({verdict['verdict_id']})", f"Upgrade Eval: {meta['id']}", lines, verdict=verdict)
    return CommandResult(False, "Usage: /upgrades [list | eval <REQ-id> [--deterministic] | inspect <VID>]")


def _handle_deploy_gate(cmd: str, args: list[str], ctx: TuiContext) -> CommandResult:
    if str(ROOT / "deploy_actor") not in sys.path:
        sys.path.insert(0, str(ROOT / "deploy_actor"))
    if cmd == "/approve" and args:
        vid, notes = args[0], (" ".join(args[1:]) if len(args) > 1 else "approved in TUI")
        vp = ctx.verdicts_dir / f"{vid}.json"
        if not vp.exists():
            return CommandResult(False, f"REFUSED: verdict not found: {vid}")
        v = json.loads(vp.read_text())
        if v.get("verdict") != "approved_for_human_review":
            return CommandResult(False, f"REFUSED: verdict {vid} is '{v.get('verdict')}', not approved_for_human_review.")
        ctx.approvals_dir.mkdir(parents=True, exist_ok=True)
        rec = {"verdict_id": vid, "candidate_id": v["candidate_id"], "approved_by": getpass.getuser(), "approved_at": scope.utc_now_iso(), "notes": notes}
        (ctx.approvals_dir / f"{vid}.json").write_text(json.dumps(rec, indent=2) + "\n")
        return CommandResult(True, f"Approved {vid} by {rec['approved_by']}. Next: /deploy {vid}")
    if cmd == "/deploy" and args:
        import deploy as deploy_mod  # noqa: E402

        ok = deploy_mod.deploy(
            args[0], verdicts_dir=ctx.verdicts_dir, approvals_dir=ctx.approvals_dir,
            backups_dir=ctx.backups_dir, ledger_path=ctx.deploy_ledger_path,
            arsenal_default_dir=ctx.arsenal_default_dir, arsenal_live_dir=ctx.arsenal_live_dir,
        )
        return CommandResult(ok, f"Deployed {args[0]} to arsenal/live/." if ok else f"Deploy blocked for {args[0]} (check verdict & approval).")
    if cmd == "/rollback" and args:
        import rollback as rollback_mod  # noqa: E402

        ok = rollback_mod.rollback(args[0], ledger_path=ctx.deploy_ledger_path)
        return CommandResult(ok, f"Rolled back {args[0]}." if ok else f"Rollback blocked for {args[0]}.")
    return CommandResult(False, f"Usage: {cmd} <ID>")


def _handle_report(args: list[str], ctx: TuiContext) -> CommandResult:
    from reporter import security_report  # noqa: E402

    sub = args[0].lower() if args else "show"
    eff_report_dir = ctx.report_dir if ctx.report_dir is not None else (
        ctx.ledger_path.parent if ctx.ledger_path != config.INCIDENTS_LEDGER_FILE else config.REPORT_DIR
    )
    snapshot = sub == "snapshot"
    domain_arg = args[1] if (len(args) > 1 and sub in ("export", "show", "path", "snapshot")) else (
        args[0] if (args and sub not in ("export", "show", "path", "snapshot")) else None
    )
    rep = security_report.generate_domain_security_report(
        domain_arg,
        ledger_path=ctx.ledger_path,
        scope_path=ctx.scope_path,
        probe_state_path=ctx.probe_state_path,
        report_dir=eff_report_dir,
        snapshot=snapshot,
    )
    path_str = str(rep["path"])
    summary = f"Security report updated: {path_str} ({rep['open_count']} open, {rep['mitigated_count']} mitigated)"
    if rep.get("snapshot_path"):
        summary += f" · snapshot: {rep['snapshot_path'].name}"
    if sub == "path":
        return CommandResult(True, path_str)
    content_lines = rep["path"].read_text(encoding="utf-8").splitlines()
    return CommandResult(True, summary, f"Security Report: {rep['domain']}", content_lines)


def _handle_cb(args: list[str], ctx: TuiContext) -> CommandResult:
    sub = args[0].lower() if args else "status"
    if sub == "reset":
        probe_loop.reset_circuit_breaker(state_path=ctx.probe_state_path)
        return CommandResult(True, "Circuit breaker reset to CLOSED (cooldown & retry counter cleared).")
    st = probe_loop.load_probe_state(ctx.probe_state_path)
    cb = probe_loop.get_circuit_breaker_status(st)
    detail = f"CB: {cb['state']}"
    if cb["trip_kind"]:
        detail += f" ({cb['trip_kind']})"
    if cb["cooldown_remaining_s"] > 0:
        detail += f" · retry in {cb['cooldown_remaining_s']}s"
    if cb["manual_resume"]:
        detail += " · PAUSED (MANUAL RESUME) — run `/cb reset`"
    return CommandResult(True, detail)


def execute_slash_command(raw: str, ctx: TuiContext) -> CommandResult:
    """Parse and execute one `/` command inside the btop TUI."""
    line = raw.strip()
    if not line:
        return CommandResult(True, "")
    try:
        tokens = shlex.split(line)
    except ValueError as exc:
        return CommandResult(False, f"Parse error: {exc}")

    cmd, args = tokens[0].lower(), tokens[1:]
    if cmd in ("/quit", "/exit", "quit", "exit"):
        return CommandResult(True, "Exiting Frugal TUI.", should_quit=True)
    if cmd in ("/help", "/"):
        lines = [f"{c:<14} {h}" for c, h in SLASH_SPEC] + [
            f"{'/ai':<14} toggle | refresh | close | <agent> (opt-in local CLI interpreter)",
            f"{'/cb':<14} reset | status (circuit breaker override & status)",
            f"{'/report':<14} show | export | path | snapshot (domain security report)",
            f"{'/errors':<14} open captured sandbox & backend tracebacks",
            "",
            "Keyboard shortcuts & clipboard:",
            "  a            Toggle opt-in AI INTERPRETER panel (r:refresh · c:copy · a:close)",
            "  o            Run single probe pass (also overrides/resets tripped CB)",
            "  p            Toggle continuous auto-probing & recovery loop",
            "  u            Evaluate latest pending UPGRADE_REQUEST-*",
            "  c            Copy selected incident, AI interpretation, error, or log line",
            "  C or y       Copy full active error traceback + last 25 event log lines",
            "  e            Open full Errors & Tracebacks modal (press 'c' inside to copy)",
            "  Shift+drag   Native terminal mouse text selection (bypasses TUI mouse capture)",
            "  q            Quit Frugal TUI",
        ]
        return CommandResult(True, "Opened help reference.", "Frugal Slash Commands & Shortcuts", lines)
    if cmd == "/status":
        ok, n = check_iem_integrity()
        return CommandResult(ok, f"IEM Integrity: {'SEALED' if ok else 'FAILED'} ({n} files) · Outcomes: {ctx.pass_outcomes}")
    if cmd == "/target":
        return _handle_target(args, ctx)
    if cmd == "/probe":
        return _handle_probe(args, ctx)
    if cmd == "/cb":
        return _handle_cb(args, ctx)
    if cmd == "/incidents":
        return _handle_incidents(args, ctx)
    if cmd == "/arsenal":
        return _handle_arsenal(args, ctx)
    if cmd in ("/upgrades", "/upgrade"):
        return _handle_upgrades(args, ctx)
    if cmd == "/report":
        return _handle_report(args, ctx)
    if cmd in ("/approve", "/deploy", "/rollback"):
        return _handle_deploy_gate(cmd, args, ctx)
    return CommandResult(False, f"Unknown command '{cmd}'. Press `/` or `/help`.")
