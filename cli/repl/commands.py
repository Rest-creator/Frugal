"""Slash-command dispatcher and readline tab-completion for Frugal REPL."""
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
import frugal_tui as tui  # noqa: E402
import scope  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from igm import generate_upgrade  # noqa: E402
from orchestrator import probe_loop  # noqa: E402
from reporter import incident_ledger  # noqa: E402

from .visuals import (
    LiveSpinner,
    is_tty,
    render_gate_pipeline,
    render_latency_sparkline,
    render_severity_bars,
)

SLASH_COMMANDS = (
    "/help", "/status", "/target", "/probe", "/incidents", "/graph",
    "/arsenal", "/upgrades", "/approve", "/deploy", "/rollback", "/clear", "/exit", "/quit",
)


@dataclass
class ReplContext:
    scope_path: Path = config.SCOPE_FILE
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE
    md_out_path: Path = config.INCIDENTS_MD_FILE
    probe_state_path: Path = config.PROBE_STATE_FILE
    candidates_dir: Path = config.CANDIDATES_DIR
    verdicts_dir: Path = config.VERDICTS_DIR
    approvals_dir: Path = config.APPROVALS_DIR
    backups_dir: Path = config.BACKUPS_DIR
    deploy_ledger_path: Path = config.DEPLOY_LEDGER_FILE
    arsenal_default_dir: Path = config.ARSENAL_DEFAULT_DIR
    arsenal_live_dir: Path = config.ARSENAL_LIVE_DIR
    pass_history: list[dict] = field(default_factory=list)
    bg_running: bool = False
    start_bg_prober: Callable[[int, str | None], str] | None = None
    stop_bg_prober: Callable[[], str] | None = None
    probe_executor: Callable | None = None


def record_pass_telemetry(ctx: ReplContext, outcome: dict) -> dict:
    res = outcome.get("result") or {}
    health = res.get("health_events") or []
    avg_ms = int(sum(int(h.get("latency_ms", 0)) for h in health) / len(health)) if health else 0
    if not outcome.get("ok") or res.get("blocked"):
        marker = "error"
    elif res.get("upgrade_requests"):
        marker = "friction"
    elif (res.get("incidents") or {}).get("created") or (res.get("incidents") or {}).get("reopened"):
        marker = "incident"
    else:
        marker = "clean"
    entry = {
        "pass": (outcome.get("state") or {}).get("pass_count", len(ctx.pass_history) + 1),
        "item_id": res.get("item_id", "-"),
        "angle": (outcome.get("angle") or {}).get("angle_name", "-"),
        "latency_ms": avg_ms,
        "outcome": marker,
    }
    ctx.pass_history.append(entry)
    ctx.pass_history[:] = ctx.pass_history[-40:]
    return entry


def print_palette() -> None:
    print(f"\n  {tui.style('Frugal Slash Commands', tui.WHITE_BOLD)}")
    groups = [
        ("Target & Probing", [
            ("/target [show|set <url_or_host>|verify <target>]", "manage authorized scope & rate limits"),
            ("/probe [once|start [sec]|stop|status|reset-breaker]", "run or manage continuous probing"),
        ]),
        ("Telemetry & Arsenal", [
            ("/incidents [open|mitigated|all|<INC-id>]", "severity bars, table, or incident detail"),
            ("/graph", "latency sparkline, severity bars & arsenal coverage"),
            ("/arsenal [list|show <item_id>]", "inspect profiles, probes & chains"),
        ]),
        ("Self-Improvement (ADR-005 Dual-Gated)", [
            ("/upgrades [list|eval <REQ-id> [--deterministic]|inspect <VID>]", "generate & 4-gate evaluate upgrades"),
            ("/approve <VERDICT-id> [notes]  |  /deploy <VID>  |  /rollback <DID>", "human gate, promote or revert"),
        ]),
        ("Session", [("/status  |  /clear  |  /help  |  /exit", "status & integrity, clear, help, quit")]),
    ]
    for grp, items in groups:
        print(f"\n  {tui.style(grp, tui.EMERALD)}")
        for cmd, desc in items:
            print(f"    {tui.style(f'{cmd:<64}', tui.WHITE)} {tui.style(desc, tui.DIM)}")
    print()


def _check_iem_integrity() -> tuple[bool, int]:
    if str(ROOT / "iem") not in sys.path:
        sys.path.insert(0, str(ROOT / "iem"))
    import integrity_check  # noqa: E402

    ok, _ = integrity_check.check()
    try:
        count = len(json.loads(config.PROTECTED_MANIFEST_FILE.read_text()).get("files", {}))
    except (OSError, json.JSONDecodeError):
        count = 0
    return ok, count


def _cmd_status(ctx: ReplContext) -> None:
    ok, sealed_n = _check_iem_integrity()
    pol = scope.load_scope(ctx.scope_path)
    open_incs = incident_ledger.query_incidents(status="open", ledger_path=ctx.ledger_path)
    ars = arsenal_registry.list_arsenal(default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir)
    reqs = sorted(ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json")) if ctx.candidates_dir.exists() else []
    st = probe_loop.load_probe_state(ctx.probe_state_path)
    integ = tui.badge(f"SEALED ({sealed_n} files)") if ok else tui.badge("INTEGRITY FAILED")
    bg_lbl = tui.badge("RUNNING") if ctx.bg_running else tui.style("IDLE", tui.DIM)
    print(f"\n  IEM Integrity : {integ}   Background Prober: {bg_lbl}")
    if pol:
        targets = pol.get("allowlisted_urls") or pol.get("allowlisted_hosts") or pol.get("allowlisted_cidrs") or []
        print(f"  Target Scope  : {', '.join(targets[:3]) or '(empty)'}  (max_rps={pol.get('max_rps')}, conc={pol.get('max_concurrency')})")
    else:
        print(f"  Target Scope  : {tui.badge('UNCONFIGURED')} run `/target set <url_or_host>`")
    print(f"  Telemetry     : Open Incidents: {len(open_incs)} | Arsenal: {len(ars)} active | Pending Upgrades: {len(reqs)} | Passes: {st.get('pass_count', 0)}\n")


def _cmd_target(args: list[str], ctx: ReplContext) -> None:
    sub = args[0].lower() if args else "show"
    if sub == "show":
        pol = scope.load_scope(ctx.scope_path)
        print(json.dumps(pol, indent=2) if pol else "  No scope.json configured (fail-closed). Use `/target set <url_or_host>`.")
    elif sub == "set" and len(args) >= 2:
        raw, pol = args[1], scope.load_scope(ctx.scope_path) or scope.default_policy()
        key = "allowlisted_urls" if raw.startswith(("http://", "https://")) else ("allowlisted_cidrs" if "/" in raw else "allowlisted_hosts")
        if raw not in pol[key]:
            pol[key].append(raw)
        saved = scope.save_scope(pol, scope_path=ctx.scope_path)
        print(f"  Scope updated ({saved.name}): added '{raw}'.")
    elif sub == "verify" and len(args) >= 2:
        allowed, reason = scope.validate_target(args[1], scope_path=ctx.scope_path)
        print(f"  {'ALLOWED' if allowed else 'BLOCKED'}: {args[1]} — {reason}")
    else:
        print("  Usage: /target [show | set <url_or_host> | verify <target>]")


def _cmd_probe(args: list[str], ctx: ReplContext) -> None:
    sub = args[0].lower() if args else "status"
    if sub == "once":
        target = args[1] if len(args) > 1 else None
        with LiveSpinner(f"Probing {target or 'default target'}...") as sp:
            outcome = probe_loop.run_probe_pass(
                target=target, state_path=ctx.probe_state_path, scope_path=ctx.scope_path,
                default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir,
                ledger_path=ctx.ledger_path, candidates_dir=ctx.candidates_dir, executor=ctx.probe_executor,
            )
            entry = record_pass_telemetry(ctx, outcome)
            sp.stop(f"  Pass #{entry['pass']} ({entry['item_id']} · {entry['angle']}) · {entry['latency_ms']}ms · {entry['outcome']}")
        if not outcome.get("ok") and outcome.get("error"):
            print(f"  {tui.style(str(outcome['error']), tui.RED)}")
    elif sub == "start":
        interval = int(args[1]) if len(args) > 1 and args[1].isdigit() else 15
        print("  " + (ctx.start_bg_prober(interval, None) if ctx.start_bg_prober else "Background prober not attached."))
    elif sub == "stop":
        print("  " + (ctx.stop_bg_prober() if ctx.stop_bg_prober else "Background prober not running."))
    elif sub == "reset-breaker":
        probe_loop.reset_circuit_breaker(state_path=ctx.probe_state_path)
        print("  Circuit breaker reset to CLOSED.")
    else:
        st = probe_loop.load_probe_state(ctx.probe_state_path)
        cb = f"OPEN ({st['circuit_reason']})" if st["circuit_open"] else "CLOSED"
        print(f"  Passes: {st['pass_count']} | Circuit: {cb} | Last: {st['last_item_id'] or '-'} ({st['last_angle'] or '-'})")


def _cmd_incidents(args: list[str], ctx: ReplContext) -> None:
    arg = args[0] if args else "open"
    all_incs = incident_ledger.query_incidents(ledger_path=ctx.ledger_path)
    if arg.upper().startswith("INC-"):
        hit = next((i for i in all_incs if i["incident_id"].upper() == arg.upper()), None)
        print(json.dumps(hit, indent=2) if hit else f"  Incident not found: {arg}")
        return
    rows = incident_ledger.query_incidents(status=None if arg == "all" else arg, ledger_path=ctx.ledger_path)
    print("\n" + render_severity_bars(all_incs) + "\n")
    if not rows:
        print(f"  No incidents matching '{arg}'.\n")
        return
    for r in rows[:20]:
        print(f"  {r['incident_id']:<16}  {r['status']:<10}  {r['severity'].upper():<8}  x{r.get('occurrence_count', 1):<3}  {r['tool_id']:<16}  {r['title']}")
    print()


def _cmd_graph(ctx: ReplContext) -> None:
    incs = incident_ledger.query_incidents(ledger_path=ctx.ledger_path)
    ars = arsenal_registry.list_arsenal(default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir)
    n_def = sum(1 for a in ars if a["source"] == "default")
    n_upg = sum(1 for a in ars if a["source"] == "upgraded")
    print("\n" + render_latency_sparkline(ctx.pass_history) + "\n\n" + render_severity_bars(incs))
    print(f"\n  Arsenal Coverage : {len(ars)} active ({n_def} default · {n_upg} upgraded)\n")


def _cmd_arsenal(args: list[str], ctx: ReplContext) -> None:
    if args and args[0] == "show" and len(args) >= 2:
        item = arsenal_registry.get_arsenal_item(args[1], default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir)
        print(json.dumps(item, indent=2) if item else f"  Arsenal item not found: {args[1]}")
        return
    for i in arsenal_registry.list_arsenal(default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir):
        print(f"  {i['id']:<30}  {i['kind']:<8}  {i['source']:<9}  {i['angle_summary']}")


def _cmd_upgrades(args: list[str], ctx: ReplContext) -> None:
    sub = args[0].lower() if args else "list"
    if sub == "list":
        reqs = sorted(ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json")) if ctx.candidates_dir.exists() else []
        if not reqs:
            print("  No pending UPGRADE_REQUEST items.")
            return
        for p in reqs:
            d = json.loads(p.read_text())
            print(f"  {d['request_id']}  [{d['friction_type']}]  kind={d['suggested_upgrade_kind']}  target={d['target']}")
    elif sub == "inspect" and len(args) >= 2:
        vp = ctx.verdicts_dir / f"{args[1]}.json"
        if not vp.exists():
            print(f"  Verdict not found: {args[1]}")
            return
        v = json.loads(vp.read_text())
        print(render_gate_pipeline(v) + "\n" + json.dumps(v, indent=2))
    elif sub == "eval" and len(args) >= 2:
        req_id, det = args[1], "--deterministic" in args[2:]
        if str(ROOT / "iem") not in sys.path:
            sys.path.insert(0, str(ROOT / "iem"))
        import run_evaluation  # noqa: E402

        with LiveSpinner(f"IGM generating upgrade for {req_id}...") as sp:
            meta, out_dir = generate_upgrade.generate_upgrade_candidate(
                req_id, deterministic=det, candidates_dir=ctx.candidates_dir,
                scope_path=ctx.scope_path, default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir,
            )
            sp.update(f"IEM 4-gate evaluating {meta['id']}...")
            verdict, _ = run_evaluation.evaluate_candidate(
                out_dir / meta["artifact_filename"], candidate_id=meta["id"], verdicts_dir=ctx.verdicts_dir
            )
            sp.stop(f"  Evaluated {meta['id']} -> {verdict['verdict']} ({verdict['verdict_id']})")
        print(render_gate_pipeline(verdict))
        print(f"  Rationale : {meta.get('rationale', '')}")
        if verdict["verdict"] == "approved_for_human_review":
            print(f"  Next      : /approve {verdict['verdict_id']} \"reviewed\"  ->  /deploy {verdict['verdict_id']}")
    else:
        print("  Usage: /upgrades [list | eval <UPGRADE_REQUEST-id> [--deterministic] | inspect <VERDICT-id>]")


def _cmd_deploy_gate(cmd: str, args: list[str], ctx: ReplContext) -> None:
    if str(ROOT / "deploy_actor") not in sys.path:
        sys.path.insert(0, str(ROOT / "deploy_actor"))
    if cmd == "/approve" and args:
        vid, notes = args[0], (" ".join(args[1:]) if len(args) > 1 else "approved in REPL")
        vp = ctx.verdicts_dir / f"{vid}.json"
        if not vp.exists():
            print(f"  REFUSED: verdict not found: {vid}")
            return
        v = json.loads(vp.read_text())
        if v.get("verdict") != "approved_for_human_review":
            print(f"  REFUSED: verdict {vid} is '{v.get('verdict')}', not approved_for_human_review.")
            return
        ctx.approvals_dir.mkdir(parents=True, exist_ok=True)
        rec = {"verdict_id": vid, "candidate_id": v["candidate_id"], "approved_by": getpass.getuser(), "approved_at": scope.utc_now_iso(), "notes": notes}
        (ctx.approvals_dir / f"{vid}.json").write_text(json.dumps(rec, indent=2) + "\n")
        print(f"  Approval recorded for {vid} by {rec['approved_by']}.")
    elif cmd == "/deploy" and args:
        import deploy as deploy_mod  # noqa: E402
        deploy_mod.deploy(
            args[0], verdicts_dir=ctx.verdicts_dir, approvals_dir=ctx.approvals_dir,
            backups_dir=ctx.backups_dir, ledger_path=ctx.deploy_ledger_path,
            arsenal_default_dir=ctx.arsenal_default_dir, arsenal_live_dir=ctx.arsenal_live_dir,
        )
    elif cmd == "/rollback" and args:
        import rollback as rollback_mod  # noqa: E402
        rollback_mod.rollback(args[0], ledger_path=ctx.deploy_ledger_path)
    else:
        print(f"  Usage: {cmd} <ID>")


def dispatch_line(raw_line: str, ctx: ReplContext) -> bool:
    """Dispatch one REPL input line. Returns False to exit the session."""
    line = raw_line.strip()
    if not line:
        return True
    if line == "/":
        print_palette()
        return True
    try:
        tokens = shlex.split(line)
    except ValueError as exc:
        print(f"  Parse error: {exc}")
        return True

    cmd, args = tokens[0].lower(), tokens[1:]
    if cmd in ("/exit", "/quit", "exit", "quit"):
        return False
    if cmd in ("/help", "help"):
        print_palette()
    elif cmd == "/clear":
        if is_tty():
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.flush()
    elif cmd == "/status":
        _cmd_status(ctx)
    elif cmd == "/target":
        _cmd_target(args, ctx)
    elif cmd == "/probe":
        _cmd_probe(args, ctx)
    elif cmd == "/incidents":
        _cmd_incidents(args, ctx)
    elif cmd == "/graph":
        _cmd_graph(ctx)
    elif cmd == "/arsenal":
        _cmd_arsenal(args, ctx)
    elif cmd == "/upgrades":
        _cmd_upgrades(args, ctx)
    elif cmd in ("/approve", "/deploy", "/rollback"):
        _cmd_deploy_gate(cmd, args, ctx)
    else:
        print(f"  Unknown command '{cmd}'. Type `/` or `/help` for the command palette.")
    return True


def build_completer(ctx: ReplContext) -> Callable[[str, int], str | None]:
    def _complete(text: str, state: int) -> str | None:
        candidates = list(SLASH_COMMANDS)
        if ctx.candidates_dir.exists():
            candidates.extend(p.stem for p in ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json"))
        if ctx.verdicts_dir.exists():
            candidates.extend(p.stem for p in ctx.verdicts_dir.glob("VERDICT-*.json"))
        candidates.extend(i["incident_id"] for i in incident_ledger.query_incidents(ledger_path=ctx.ledger_path))
        candidates.extend(a["id"] for a in arsenal_registry.list_arsenal(default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir))
        matches = sorted({c for c in candidates if c.startswith(text)})
        return matches[state] if state < len(matches) else None

    return _complete
