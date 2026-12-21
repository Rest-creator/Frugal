"""Interactive Claude Code-style REPL shell & background prober for Frugal V1."""
from __future__ import annotations

import json
import sys
import threading
import time

try:
    import readline
except ImportError:  # pragma: no cover
    readline = None  # type: ignore[assignment]

import config
import frugal_tui as tui
import scope
from arsenal import registry as arsenal_registry
from orchestrator import probe_loop
from reporter import incident_ledger

from .commands import (
    ReplContext,
    _check_iem_integrity,
    build_completer,
    dispatch_line,
    record_pass_telemetry,
)
from .visuals import is_tty, term_width

PROMPT = "frugal > "


class _BackgroundProber:
    """Daemon thread running continuous rotating probe passes without blocking REPL input."""

    def __init__(self, ctx: ReplContext, print_lock: threading.Lock) -> None:
        self._ctx = ctx
        self._lock = print_lock
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None

    def _emit_above_prompt(self, line: str) -> None:
        with self._lock:
            if is_tty():
                buf = readline.get_line_buffer() if readline else ""
                sys.stdout.write(f"\r\033[K{line}\n{PROMPT}{buf}")
                sys.stdout.flush()
            else:
                print(line, flush=True)

    def _worker(self, interval_s: int, target: str | None) -> None:
        while not self._stop_evt.is_set():
            outcome = probe_loop.run_probe_pass(
                target=target,
                state_path=self._ctx.probe_state_path,
                scope_path=self._ctx.scope_path,
                default_dir=self._ctx.arsenal_default_dir,
                live_dir=self._ctx.arsenal_live_dir,
                ledger_path=self._ctx.ledger_path,
                candidates_dir=self._ctx.candidates_dir,
                executor=self._ctx.probe_executor,
            )
            entry = record_pass_telemetry(self._ctx, outcome)
            res = outcome.get("result") or {}
            created = len((res.get("incidents") or {}).get("created") or [])
            upgs = len(res.get("upgrade_requests") or [])
            stamp = time.strftime("%H:%M:%S")
            msg = (
                f"  [{stamp}] Pass #{entry['pass']} ({entry['angle']}) · "
                f"{entry['latency_ms']}ms · +{created} incident · {upgs} upgrade request"
            )
            if outcome.get("circuit_open"):
                msg += " · CIRCUIT TRIPPED (paused)"
                self._emit_above_prompt(msg)
                break
            if res.get("blocked"):
                msg += f" · {res.get('error')}"
                self._emit_above_prompt(msg)
                break
            self._emit_above_prompt(msg)
            self._stop_evt.wait(max(1, interval_s))
        self._ctx.bg_running = False

    def start(self, interval_s: int = 15, target: str | None = None) -> str:
        if self._thread and self._thread.is_alive():
            return "Background prober is already running."
        self._stop_evt.clear()
        self._ctx.bg_running = True
        self._thread = threading.Thread(target=self._worker, args=(interval_s, target), daemon=True)
        self._thread.start()
        return f"Background prober started (interval={interval_s}s). Use `/probe stop` to pause."

    def stop(self) -> str:
        if not self._thread or not self._thread.is_alive():
            self._ctx.bg_running = False
            return "Background prober is not running."
        self._stop_evt.set()
        self._thread.join(timeout=2.0)
        self._ctx.bg_running = False
        return "Background prober stopped."


def render_boot_header(ctx: ReplContext) -> str:
    """Render the clean, minimal Frugal V1 boot banner & live status strip."""
    w = min(term_width(), 92)
    rule = "─" * max(40, w - 4)
    ok, sealed_n = _check_iem_integrity()
    pol = scope.load_scope(ctx.scope_path)
    open_incs = incident_ledger.query_incidents(status="open", ledger_path=ctx.ledger_path)
    ars = arsenal_registry.list_arsenal(default_dir=ctx.arsenal_default_dir, live_dir=ctx.arsenal_live_dir)
    reqs = sorted(ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json")) if ctx.candidates_dir.exists() else []

    integ = tui.badge(f"SEALED ({sealed_n} files)") if ok else tui.badge("INTEGRITY FAILED")
    bg_state = "RUNNING" if ctx.bg_running else "IDLE"
    if pol:
        targets = pol.get("allowlisted_urls") or pol.get("allowlisted_hosts") or pol.get("allowlisted_cidrs") or []
        target_line = f"{', '.join(targets[:3]) or '(empty)'}  (max_rps={pol.get('max_rps')}, conc={pol.get('max_concurrency')})"
    else:
        target_line = "unconfigured (fail-closed — run `/target set <url_or_host>`)"

    lines = [
        "",
        f"  {tui.style('Frugal V1', f'1;{tui.EMERALD}')}  {tui.style('·', tui.DIM_DARK)}  "
        f"{tui.style('Self-learning defensive security', tui.WHITE)}  "
        f"{tui.style('·', tui.DIM_DARK)}  IEM Integrity: {integ}",
        f"  {tui.style(rule, tui.DIM_DARK)}",
        f"  Target    : {tui.style(target_line, tui.WHITE)}",
        f"  Telemetry : Open Incidents: {len(open_incs)} | Arsenal: {len(ars)} active | "
        f"Pending Upgrades: {len(reqs)} | Background Prober: {bg_state}",
        f"  {tui.style('Get started:', tui.DIM)}  type `/` for commands · `/probe once` · `/graph` · `/incidents` · `> frugal status`",
        "",
    ]
    return "\n".join(lines)


def _setup_readline(ctx: ReplContext) -> None:
    if readline is None or not is_tty(sys.stdin):
        return
    try:
        readline.set_completer_delims(" \t\n")
        readline.set_completer(build_completer(ctx))
        readline.parse_and_bind("tab: complete")
    except Exception:
        pass


def run_session(ctx: ReplContext | None = None) -> int:
    """Launch the interactive Frugal REPL session."""
    active_ctx = ctx or ReplContext()
    print_lock = threading.Lock()
    bg = _BackgroundProber(active_ctx, print_lock)
    active_ctx.start_bg_prober = bg.start
    active_ctx.stop_bg_prober = bg.stop

    print(render_boot_header(active_ctx))

    # Non-interactive pipe (e.g. `python3 frugal_cli.py` with no stdin): process piped lines if any, then exit 0 cleanly
    if not is_tty(sys.stdin):
        for raw in sys.stdin:
            if not dispatch_line(raw, active_ctx):
                break
        bg.stop()
        return 0

    _setup_readline(active_ctx)
    try:
        while True:
            try:
                raw_line = input(PROMPT)
            except EOFError:
                print()
                break
            except KeyboardInterrupt:
                print("\n  (Use `/exit` or Ctrl+D to quit.)")
                continue

            if not dispatch_line(raw_line, active_ctx):
                break
    finally:
        bg.stop()
    return 0
