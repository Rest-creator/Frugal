"""btop-inspired 4-pane curses TUI event loop for Frugal V1 (stdlib-only).

Panes:
  Top bar (1 row)     : FRUGAL V1 · Active Target · IEM SEALED · Breaker · Clock & RPS
  Pane 1 (top full)   : 2x4 Braille Latency Graph (65%) + Live Prober Meters (35%)
  Pane 2 (mid split)  : Incident Ledger Table (58%) + Arsenal & 4-Gate Pipeline (42%)
  Pane 3 (bottom)     : Live Event Ring-Buffer + Interactive `frugal > ` Slash Prompt
"""
from __future__ import annotations

import curses
import json
import sys
import threading
import time
from collections import deque

import scope
from arsenal import registry as arsenal_registry
from orchestrator import probe_loop
from reporter import incident_ledger

from .braille import plot_latency_series, render_block_meter
from .commands import (
    TuiContext,
    check_iem_integrity,
    execute_slash_command,
    record_outcome_metrics,
)
from .mascot import format_active_arsenal_row, render_mascot_block
from .widgets import (
    apply_tab_completion,
    draw_autocomplete_popup,
    draw_box,
    draw_modal,
    fit_text,
    format_gate_bar,
    match_slash_autocomplete,
    safe_addstr,
    window_slice,
)

SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")


class _TuiApp:
    def __init__(self, ctx: TuiContext) -> None:
        self.ctx = ctx
        self.lock = threading.Lock()
        self.events: deque[str] = deque(maxlen=60)
        self.bg_stop = threading.Event()
        self.bg_thread: threading.Thread | None = None
        self.bg_running = False
        self._cmd_running = False
        self.busy_label: str | None = None
        self.selected_inc = 0
        self.cmd_mode = False
        self.cmd_buf = ""
        self.modal_title: str | None = None
        self.modal_lines: list[str] = []
        self.modal_scroll = 0
        self.frame = 0
        self.iem_ok, self.iem_count = check_iem_integrity()
        self._snap_ttl = 0.5
        self._snap_ts = 0.0
        self._snap_dirty = True
        self._snap: tuple[dict | None, dict, list[dict], list[dict], list, list] = (None, {}, [], [], [], [])

        self.ctx.start_bg_prober = self._start_bg
        self.ctx.stop_bg_prober = self._stop_bg
        self.ctx.on_event = self._log
        self.ctx.on_step = self._set_active_step
        self._log("Frugal V1 TUI ready. Press `/` for commands, `o` probe once, `p` continuous, `q` quit.")

    def _set_active_step(self, item_id: str, step_label: str) -> None:
        with self.lock:
            self.ctx.active_arsenal_id = item_id
            self.ctx.active_step_label = step_label
            self.ctx.phase_subtitle = f"{item_id} · {step_label}"

    def _invalidate_snapshot(self) -> None:
        with self.lock:
            self._snap_dirty = True

    def _load_snapshot(self, *, force: bool = False) -> tuple[dict | None, dict, list[dict], list[dict], list, list]:
        now = time.monotonic()
        with self.lock:
            needs = force or self._snap_dirty or (now - self._snap_ts) >= self._snap_ttl
            cached = self._snap
        if not needs:
            return cached
        pol = scope.load_scope(self.ctx.scope_path)
        st = probe_loop.load_probe_state(self.ctx.probe_state_path)
        incs = incident_ledger.query_incidents(ledger_path=self.ctx.ledger_path)
        ars = arsenal_registry.list_arsenal(default_dir=self.ctx.arsenal_default_dir, live_dir=self.ctx.arsenal_live_dir)
        reqs = sorted(self.ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json")) if self.ctx.candidates_dir.exists() else []
        verdicts = sorted(self.ctx.verdicts_dir.glob("VERDICT-*.json")) if self.ctx.verdicts_dir.exists() else []
        snap = (pol, st, incs, ars, reqs, verdicts)
        with self.lock:
            self._snap = snap
            self._snap_ts = now
            self._snap_dirty = False
        return snap

    def _autocomplete_ids(self) -> list[str]:
        _, _, incs, ars, reqs, verdicts = self._load_snapshot()
        return (
            [p.stem for p in reqs]
            + [a["id"] for a in ars]
            + [v.stem for v in verdicts]
            + [i["incident_id"] for i in incs]
        )

    def _clear_active_state(self) -> None:
        with self.lock:
            self.ctx.active_arsenal_id = None
            self.ctx.active_step_label = ""
            self.ctx.phase = "idle"
            self.ctx.phase_started_at = None
            self.ctx.phase_subtitle = ""
            self.busy_label = None
            self._snap_dirty = True

    def _log(self, msg: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        with self.lock:
            self.events.append(f"[{stamp}] {msg}")

    def _start_bg(self, interval_s: int = 10, target: str | None = None) -> str:
        if self.bg_thread and self.bg_thread.is_alive():
            return "Background prober already running."
        self.bg_stop.clear()
        self.bg_running = True

        def _worker() -> None:
            while not self.bg_stop.is_set():
                with self.lock:
                    self.busy_label = "Probing target..."
                    self.ctx.phase = "probing"
                    self.ctx.phase_started_at = time.monotonic()
                outcome = probe_loop.run_probe_pass(
                    target=target, state_path=self.ctx.probe_state_path, scope_path=self.ctx.scope_path,
                    default_dir=self.ctx.arsenal_default_dir, live_dir=self.ctx.arsenal_live_dir,
                    ledger_path=self.ctx.ledger_path, candidates_dir=self.ctx.candidates_dir,
                    executor=self.ctx.probe_executor, on_event=self._log, on_step=self._set_active_step,
                )
                self._clear_active_state()
                ms, kind = record_outcome_metrics(self.ctx, outcome)
                st = outcome.get("state") or {}
                res = outcome.get("result") or {}
                if outcome.get("circuit_open"):
                    self._log(f"CIRCUIT TRIPPED ({st.get('circuit_reason')}) — prober paused.")
                    break
                if res.get("blocked") or not outcome.get("ok"):
                    self._log(f"Probe blocked/error: {res.get('error') or outcome.get('error')}")
                    break
                self._log(f"Pass #{st.get('pass_count', '?')} ({st.get('last_angle')}) · {ms}ms · {kind}")
                self.bg_stop.wait(max(1, interval_s))
            self.bg_running = False

        self.bg_thread = threading.Thread(target=_worker, daemon=True)
        self.bg_thread.start()
        self._log(f"Background prober started (interval={interval_s}s).")
        return f"Background prober started (interval={interval_s}s)."

    def _stop_bg(self) -> str:
        if not self.bg_thread or not self.bg_thread.is_alive():
            self.bg_running = False
            return "Background prober not running."
        self.bg_stop.set()
        self.bg_thread.join(timeout=2.0)
        self.bg_running = False
        self._log("Background prober stopped.")
        return "Background prober stopped."

    def _run_async_cmd(self, raw: str) -> None:
        with self.lock:
            if self._cmd_running:
                self.events.append(f"[{time.strftime('%H:%M:%S')}] Busy — wait for current command to finish before running `{raw}`.")
                return
            self._cmd_running = True
            self.busy_label = f"Running {raw}..."
            self.ctx.phase = "probing" if raw.startswith("/probe") else ("igm" if raw.startswith("/upgrades eval") else "idle")
            self.ctx.phase_started_at = time.monotonic()
            self.ctx.phase_subtitle = raw

        def _job() -> None:
            try:
                res = execute_slash_command(raw, self.ctx)
            except Exception as exc:
                self._log(f"Command error ({raw}): {exc}")
            else:
                if res.summary:
                    self._log(res.summary)
                if res.modal_title:
                    with self.lock:
                        self.modal_title = res.modal_title
                        self.modal_lines = list(res.modal_lines)
                        self.modal_scroll = 0
            finally:
                with self.lock:
                    self._cmd_running = False
                self._clear_active_state()

        threading.Thread(target=_job, daemon=True).start()

    def _init_colors(self) -> dict[str, int]:
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_GREEN, bg)   # emerald
        curses.init_pair(2, curses.COLOR_YELLOW, bg)  # amber
        curses.init_pair(3, curses.COLOR_RED, bg)     # coral/red
        curses.init_pair(4, curses.COLOR_CYAN, bg)    # cyan
        curses.init_pair(5, curses.COLOR_WHITE, bg)   # white
        return {
            "green": curses.color_pair(1) | curses.A_BOLD,
            "amber": curses.color_pair(2) | curses.A_BOLD,
            "red": curses.color_pair(3) | curses.A_BOLD,
            "cyan": curses.color_pair(4),
            "white": curses.color_pair(5) | curses.A_BOLD,
            "dim": curses.color_pair(5) | curses.A_DIM,
            "sel": curses.A_REVERSE,
        }

    def _draw_all(self, stdscr, c: dict[str, int]) -> None:
        max_y, max_x = stdscr.getmaxyx()
        stdscr.erase()
        if max_y < 24 or max_x < 80:
            safe_addstr(stdscr, 1, 2, f"Frugal TUI requires at least 80x24 (current: {max_x}x{max_y}). Resize or press q.", c["amber"])
            stdscr.refresh()
            return

        pol, st, incs, ars, reqs, _verdicts = self._load_snapshot()

        # Top status bar (row 0)
        tgt_txt = (pol.get("allowlisted_urls") or pol.get("allowlisted_hosts") or ["unconfigured"])[0] if pol else "unconfigured"
        rps_cap = pol.get("max_rps", 5.0) if pol else 0.0
        cb_txt = "OPEN" if st.get("circuit_open") else "CLOSED"
        clock = time.strftime("%H:%M:%S")
        safe_addstr(stdscr, 0, 1, "FRUGAL V1", c["green"])
        safe_addstr(stdscr, 0, 12, f"· Target: {fit_text(tgt_txt, 24, pad=False)}", c["white"])
        safe_addstr(stdscr, 0, 46, f"· IEM: {'SEALED' if self.iem_ok else 'FAIL'}({self.iem_count})", c["green"] if self.iem_ok else c["red"])
        safe_addstr(stdscr, 0, 66, f"· CB: {cb_txt}", c["red"] if st.get("circuit_open") else c["green"])
        right_top = f"RPS≤{rps_cap} · {clock}"
        safe_addstr(stdscr, 0, max(78, max_x - len(right_top) - 1), right_top, c["dim"])

        # Dynamic pane heights (ensure Pane 1 fits 3-line dancing mascot + meters)
        p1_h = max(8, min(10, (max_y - 2) // 3))
        p3_h = max(5, min(7, (max_y - 2) // 4))
        p2_h = max(6, max_y - 2 - p1_h - p3_h)
        p1_y, p2_y, p3_y = 1, 1 + p1_h, 1 + p1_h + p2_h

        # Pane 1: Probe Telemetry & Braille Latency Graph
        draw_box(stdscr, p1_y, 0, p1_h, max_x, "¹ PROBE TELEMETRY & CIRCUIT HEALTH", right_hint="o:once p:auto", border_attr=c["cyan"], title_attr=c["green"])
        left_w = int((max_x - 4) * 0.64)
        right_x = 2 + left_w + 1
        right_w = max(20, max_x - right_x - 2)
        graph_rows = max(2, p1_h - 3)
        graph = plot_latency_series(self.ctx.latencies, cols=max(10, left_w - 8), rows=graph_rows, threshold=3000)
        for r_idx, (lbl, gl, sev) in enumerate(zip(graph["y_labels"], graph["lines"], graph["row_severities"])):
            attr = c["red"] if sev == "high" else (c["amber"] if sev == "mid" else c["green"])
            safe_addstr(stdscr, p1_y + 1 + r_idx, 2, f"{lbl:<6} ", c["dim"])
            safe_addstr(stdscr, p1_y + 1 + r_idx, 9, gl, attr)
        lat_stat = f"samples={len(self.ctx.latencies)} last={self.ctx.latencies[-1] if self.ctx.latencies else 0}ms threshold=3000ms"
        safe_addstr(stdscr, p1_y + p1_h - 2, 2, fit_text(lat_stat, left_w, pad=False), c["dim"])

        # Right metrics + animated Frugal Sentinel Avatar inside Pane 1
        m_w = max(8, right_w - 18)
        cur_rps = rps_cap * (0.6 if self.bg_running else 0.15) if pol else 0.0
        health_score = 0 if st.get("circuit_open") else 100
        with self.lock:
            cur_phase, p_start, p_sub = self.ctx.phase, self.ctx.phase_started_at, self.ctx.phase_subtitle
            act_id, act_step = self.ctx.active_arsenal_id, self.ctx.active_step_label
        mascot_lines = render_mascot_block(cur_phase, self.frame, started_at=p_start, subtitle=p_sub)
        m_attr = c["amber"] if cur_phase != "idle" else c["green"]
        for m_idx, m_line in enumerate(mascot_lines):
            safe_addstr(stdscr, p1_y + 1 + m_idx, right_x, fit_text(m_line, right_w), m_attr if m_idx == 0 else c["cyan"])
        safe_addstr(stdscr, p1_y + 4, right_x, fit_text(f"Rate   : {render_block_meter(cur_rps, max(0.1, rps_cap), m_w)} {cur_rps:.1f}/{rps_cap}", right_w), c["green"])
        safe_addstr(stdscr, p1_y + 5, right_x, fit_text(f"Health : {render_block_meter(health_score, 100, m_w)} {health_score}%", right_w), c["green"] if health_score else c["red"])
        if p1_h >= 9:
            po = self.ctx.pass_outcomes
            safe_addstr(stdscr, p1_y + 6, right_x, fit_text(f"Sweeps : #{st.get('pass_count', 0)} · ok={po['clean']} inc={po['incident']} fric={po['friction']}", right_w), c["dim"])

        # Pane 2 Left: Incident Ledger
        p2_lw = int(max_x * 0.58)
        p2_rw = max_x - p2_lw
        draw_box(stdscr, p2_y, 0, p2_h, p2_lw, "² DEDUPLICATED INCIDENT LEDGER", right_hint="↑↓:sel Enter:detail", border_attr=c["cyan"], title_attr=c["amber"])
        crit = sum(1 for i in incs if i.get("severity") == "critical" and i.get("status") == "open")
        high = sum(1 for i in incs if i.get("severity") == "high" and i.get("status") == "open")
        med = sum(1 for i in incs if i.get("severity") == "medium" and i.get("status") == "open")
        mit = sum(1 for i in incs if i.get("status") == "mitigated")
        tbl_h = max(1, p2_h - 3)
        self.selected_inc, inc_start, inc_end = window_slice(len(incs), self.selected_inc, tbl_h)
        pos_tag = f" [{self.selected_inc + 1}/{len(incs)}]" if len(incs) > tbl_h else ""
        safe_addstr(stdscr, p2_y + 1, 2, fit_text(f"CRIT:{crit} HIGH:{high} MED:{med} | OPEN:{len(incs)-mit} MIT:{mit}{pos_tag}", p2_lw - 4), c["amber"])
        for row_idx, inc_idx in enumerate(range(inc_start, inc_end)):
            inc = incs[inc_idx]
            row_txt = f"{inc['incident_id'][:12]} {inc['severity'][:4].upper():<4} x{inc.get('occurrence_count',1):<2} {inc['tool_id'][:10]:<10} {inc['location']}"
            attr = c["sel"] if inc_idx == self.selected_inc else (c["red"] if inc["severity"] in ("critical", "high") else c["white"])
            safe_addstr(stdscr, p2_y + 2 + row_idx, 2, fit_text(row_txt, p2_lw - 4), attr)

        # Pane 2 Right: Arsenal & Upgrade Pipeline (with live active-tool highlighting)
        draw_box(stdscr, p2_y, p2_lw, p2_h, p2_rw, "³ ARSENAL & UPGRADE PIPELINE", right_hint="u:eval", border_attr=c["cyan"], title_attr=c["green"])
        safe_addstr(stdscr, p2_y + 1, p2_lw + 2, format_gate_bar(self.ctx.selected_verdict, p2_rw - 4), c["green"] if self.ctx.selected_verdict else c["dim"])
        r_avail = max(1, p2_h - 3)
        combined = []
        for a in ars[: max(1, r_avail - len(reqs))]:
            is_act = (act_id == a["id"])
            row_txt = format_active_arsenal_row(a["id"], a["source"], is_active=is_act, step_label=act_step, tick=self.frame)
            row_attr = (c["amber"] | curses.A_REVERSE) if is_act else (c["dim"] if act_id else c["white"])
            combined.append((row_txt, row_attr))
        for rp in reqs[: max(1, r_avail - len(combined))]:
            combined.append((f"  [UPG] {rp.stem}", c["amber"]))
        for idx, (txt, attr) in enumerate(combined[:r_avail]):
            safe_addstr(stdscr, p2_y + 2 + idx, p2_lw + 2, fit_text(txt, p2_rw - 4), attr)

        # Pane 3: Live Event Stream
        spin = SPINNER_FRAMES[self.frame % len(SPINNER_FRAMES)]
        p3_hint = f"{spin} {self.busy_label or 'probing'}" if (self.bg_running or self.busy_label) else "/:cmd q:quit"
        draw_box(stdscr, p3_y, 0, p3_h, max_x, "⁴ LIVE EVENT STREAM & SLASH COMMANDS", right_hint=p3_hint, border_attr=c["cyan"], title_attr=c["white"])
        ev_h = max(1, p3_h - 2)
        with self.lock:
            recent_ev = list(self.events)[-ev_h:]
        for idx, line in enumerate(recent_ev):
            safe_addstr(stdscr, p3_y + 1 + idx, 2, fit_text(line, max_x - 4), c["dim"])

        # Bottom prompt bar (row max_y - 1)
        prompt_y = max_y - 1
        if self.cmd_mode:
            safe_addstr(stdscr, prompt_y, 0, fit_text(f"frugal > {self.cmd_buf}▌", max_x - 1), c["green"])
            matches = match_slash_autocomplete(self.cmd_buf, extra_ids=self._autocomplete_ids())
            if matches:
                draw_autocomplete_popup(stdscr, prompt_y, 2, matches, border_attr=c["cyan"], cmd_attr=c["green"], hint_attr=c["dim"])
        else:
            safe_addstr(stdscr, prompt_y, 0, fit_text("frugal >  (press `/` for slash commands · `o` once · `p` auto · `u` eval upgrade · `q` quit)", max_x - 1), c["dim"])

        if self.modal_title:
            with self.lock:
                self.modal_scroll = draw_modal(
                    stdscr,
                    self.modal_title,
                    self.modal_lines,
                    scroll=self.modal_scroll,
                    border_attr=c["green"],
                    title_attr=c["white"],
                    text_attr=c["white"],
                )

        stdscr.refresh()

    def run(self, stdscr) -> int:
        curses.curs_set(0)
        stdscr.nodelay(True)
        stdscr.timeout(100)  # ~10 FPS refresh
        colors = self._init_colors()

        try:
            while True:
                self.frame += 1
                self._draw_all(stdscr, colors)
                ch = stdscr.getch()
                if ch == -1 or ch == curses.KEY_RESIZE:
                    continue

                if self.modal_title:
                    if ch in (27, 10, 13, ord("q")):
                        self.modal_title, self.modal_lines, self.modal_scroll = None, [], 0
                    elif ch in (curses.KEY_UP, ord("k")):
                        self.modal_scroll = max(0, self.modal_scroll - 1)
                    elif ch in (curses.KEY_DOWN, ord("j")):
                        self.modal_scroll += 1
                    elif ch == curses.KEY_PPAGE:
                        self.modal_scroll = max(0, self.modal_scroll - 10)
                    elif ch == curses.KEY_NPAGE:
                        self.modal_scroll += 10
                    elif ch == curses.KEY_HOME:
                        self.modal_scroll = 0
                    elif ch == curses.KEY_END:
                        self.modal_scroll = len(self.modal_lines)
                    continue

                if self.cmd_mode:
                    if ch == 27:  # Esc
                        self.cmd_mode, self.cmd_buf = False, ""
                    elif ch in (10, 13):  # Enter
                        raw = self.cmd_buf.strip()
                        self.cmd_mode, self.cmd_buf = False, ""
                        if raw in ("/quit", "/exit"):
                            break
                        if raw:
                            self._run_async_cmd(raw)
                    elif ch in (curses.KEY_BACKSPACE, 127, 8):
                        self.cmd_buf = self.cmd_buf[:-1]
                        if not self.cmd_buf:
                            self.cmd_mode = False
                    elif ch == 9:  # Tab autocomplete
                        self.cmd_buf = apply_tab_completion(self.cmd_buf, extra_ids=self._autocomplete_ids())
                    elif 32 <= ch <= 126:
                        self.cmd_buf += chr(ch)
                    continue

                if ch == ord("q"):
                    break
                if ch == ord("/"):
                    self.cmd_mode, self.cmd_buf = True, "/"
                elif ch in (curses.KEY_UP, ord("k")):
                    self.selected_inc = max(0, self.selected_inc - 1)
                elif ch in (curses.KEY_DOWN, ord("j")):
                    self.selected_inc += 1
                elif ch in (10, 13):
                    _, _, incs, _, _, _ = self._load_snapshot()
                    if incs and 0 <= self.selected_inc < len(incs):
                        inc = incs[self.selected_inc]
                        self.modal_title = f"Incident {inc['incident_id']}"
                        self.modal_lines = json.dumps(inc, indent=2).splitlines()
                        self.modal_scroll = 0
                elif ch == ord("o"):
                    self._run_async_cmd("/probe once")
                elif ch == ord("p"):
                    self._stop_bg() if self.bg_running else self._start_bg(10, None)
                elif ch == ord("u"):
                    reqs = sorted(self.ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json")) if self.ctx.candidates_dir.exists() else []
                    if reqs:
                        self._run_async_cmd(f"/upgrades eval {reqs[0].stem} --deterministic")
                    else:
                        self._log("No pending UPGRADE_REQUEST items to evaluate.")
        finally:
            self._stop_bg()
        return 0


def run_tui(ctx: TuiContext | None = None) -> int:
    """Launch the btop-style curses TUI, falling back cleanly when non-TTY."""
    if not (sys.stdout.isatty() and sys.stdin.isatty()):
        from cli.repl.session import run_session

        return run_session()
    app = _TuiApp(ctx or TuiContext())
    return int(curses.wrapper(app.run))
