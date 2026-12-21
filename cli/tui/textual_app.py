"""FRUGAL V1.4 — Live High-Density Textual Cyber Ops TUI.

100% live backend state — zero mock/demo data or synthetic waveforms:
  - Header Bar: Scope-validated Target, Sandbox health, IEM SHA-256 seal,
    Circuit Breaker, real rolling RPS vs cap, Cycle #, Health %, live clock
  - Pane 1: Probe Telemetry & Live Swarm Heartbeat (rolling 60s real latency
    Braille oscilloscope + lifecycle avatar + dynamic arsenal/registry matrix)
  - Pane 2 (55%): Deduplicated Incident Ledger (`reporter/incident_ledger.py`)
  - Pane 3 (45%): Arsenal & Self-Improvement Pipeline (`arsenal/`, `igm/`,
    `scenario_harness/`, `deploy_actor/`, `orchestrator/run_cycle.py`)
  - Pane 4: Live Event Stream & Autonomous Action Log (thread-safe queue +
    full traceback/error capture viewable via `e` or `/errors`)
  - Bottom Command Bar: `/` slash commands with inline Tab autocomplete +
    `o` once, `p` auto loop, `u` eval upgrade, `e` errors, `q` quit
"""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import threading
import time
import traceback
from typing import Any, Sequence

from rich.text import Text
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, ListItem, ListView, RichLog, Static

from ai import SUPPORTED_AGENTS, SYSTEM_PROMPT, AgentResult, build_live_snapshot, invoke_local_agent, resolve_agent
from orchestrator import probe_loop, run_cycle as orchestrator_cycle

from .braille import BRAILLE_BASE, BrailleCanvas, render_block_meter
from .commands import CommandResult, TuiContext, execute_slash_command, record_outcome_metrics
from .textual_state import (
    CLAUDE_GLYPHS,
    SPINNER_FRAMES,
    LiveTelemetryEngine,
    LogEvent,
    SwarmToolState,
)
from .widgets import SLASH_SPEC, fit_text, match_slash_autocomplete

LIVE_SLASH_SPEC: tuple[tuple[str, str], ...] = SLASH_SPEC + (
    ("/ai", "toggle | refresh | close | claude | agy | codex | gemini (opt-in AI interpreter)"),
    ("/cb", "reset | status (circuit breaker override & cooldown status)"),
    ("/upgrade", "alias for /upgrades (list | eval <REQ-id> | inspect <VID>)"),
    ("/report", "show | export | path | snapshot (agent-ready domain security report)"),
    ("/errors", "open captured sandbox & backend tracebacks"),
)

STYLE_TO_HEX: dict[str, str] = {
    "cyan": "#22D3EE",
    "red": "#EF4444",
    "amber": "#F59E0B",
    "orange": "#F97316",
    "green": "#22C55E",
    "yellow": "#FACC15",
    "dim": "#64748B",
}

SEVERITY_COLORS: dict[str, str] = {
    "critical": "bold #EF4444",
    "high": "bold #F97316",
    "medium": "bold #F59E0B",
    "low": "bold #22D3EE",
    "info": "#94A3B8",
}

SEVERITY_SHORT: dict[str, str] = {
    "critical": "CRIT",
    "high": "HIGH",
    "medium": "MED ",
    "low": "LOW ",
    "info": "INFO",
}


def match_textual_autocomplete(prefix: str, *, extra_ids: Sequence[str] = ()) -> list[tuple[str, str]]:
    """Autocomplete live slash commands including `/upgrade` and `/errors`."""
    stripped = prefix.lstrip()
    if not stripped.startswith("/"):
        return []
    parts = stripped.split()
    if len(parts) <= 1 and not stripped.endswith(" "):
        q = parts[0].lower() if parts else "/"
        return [(cmd, hint) for cmd, hint in LIVE_SLASH_SPEC if cmd.startswith(q)]
    if parts[0].lower() == "/ai":
        arg = "" if stripped.endswith(" ") else parts[-1].lower()
        opts = (
            ("refresh", "re-run AI interpretation on latest live snapshot"),
            ("close", "hide AI INTERPRETER panel"),
            ("claude", "run interpreter via local claude CLI"),
            ("agy", "run interpreter via local agy CLI"),
            ("codex", "run interpreter via local codex CLI"),
            ("gemini", "run interpreter via local gemini CLI"),
        )
        return [(tok, desc) for tok, desc in opts if tok.startswith(arg)]
    if parts[0].lower() == "/cb":
        arg = "" if stripped.endswith(" ") else parts[-1].lower()
        opts = (("reset", "reset tripped breaker to CLOSED"), ("status", "show circuit breaker state & cooldown"))
        return [(tok, desc) for tok, desc in opts if tok.startswith(arg)]
    if parts[0].lower() == "/upgrade":
        rebuilt = "/upgrades" + stripped[len("/upgrade") :]
        return match_slash_autocomplete(rebuilt, extra_ids=extra_ids)
    if parts[0].lower() == "/report":
        arg = "" if stripped.endswith(" ") else parts[-1].lower()
        opts = (
            ("show", "generate & preview security_report.md"),
            ("export", "force-write domain security_report.md"),
            ("path", "print current domain report path"),
            ("snapshot", "write report + timestamped snapshot"),
        )
        return [(tok, desc) for tok, desc in opts if tok.startswith(arg)]
    return match_slash_autocomplete(prefix, extra_ids=extra_ids)


def apply_textual_tab_completion(cmd_buf: str, *, extra_ids: Sequence[str] = ()) -> str:
    matches = match_textual_autocomplete(cmd_buf, extra_ids=extra_ids)
    if not matches:
        return cmd_buf
    tok = matches[0][0]
    if tok.startswith("/"):
        return tok + " "
    if cmd_buf.endswith(" "):
        return cmd_buf + tok + " "
    return cmd_buf.rsplit(" ", 1)[0] + " " + tok + " "


def copy_text_to_clipboard(app: App[Any], text: str) -> tuple[bool, str]:
    """Copy text using Textual OSC 52 plus native Wayland/X11 clipboard fallbacks."""
    if not text:
        return False, "nothing to copy"
    methods: list[str] = []
    try:
        app.copy_to_clipboard(text)
        methods.append("OSC 52")
    except Exception:
        pass

    for bin_name, cmd in (
        ("wl-copy", ["wl-copy"]),
        ("xclip", ["xclip", "-selection", "clipboard"]),
        ("xsel", ["xsel", "--clipboard", "--input"]),
    ):
        if shutil.which(bin_name):
            try:
                proc = subprocess.run(cmd, input=text, text=True, capture_output=True, timeout=2)
                if proc.returncode == 0:
                    methods.append(bin_name)
                    break
            except (OSError, subprocess.TimeoutExpired):
                continue

    if methods:
        return True, "+".join(methods)
    return False, "no clipboard backend available"


def render_latency_oscilloscope(
    latencies: Sequence[int | float],
    *,
    cols: int,
    rows: int = 7,
    threshold_ms: float = 3000.0,
    area_fill: bool = True,
) -> list[Text]:
    """Render a btop-style high-resolution 2x4 Braille line graph across 6–8+ rows.

    - Uses continuous Bresenham line interpolation on the 2x4 Braille sub-pixel grid
      (`U+2800`..`U+28FF`) with zero disconnected dots or ASCII `.`/`|` fillers.
    - Optional faint stippled area fill beneath the curve for visual depth.
    - Fixed-width right-aligned Y-axis gutter (`7 chars` + `│`/`┤`) that never collides.
    - Draws the muted gray dashed threshold line on its own pass so it never overwrites
      or fragments the active latency curve.
    """
    cols = max(14, cols)
    rows = max(6, rows)
    clean = [max(0.0, float(v)) for v in latencies]

    peak = max(clean) if clean else 0.0
    y_max = max(threshold_ms * 1.15, peak * 1.15, 500.0)

    curve_canvas = BrailleCanvas(cols, rows)
    fill_canvas = BrailleCanvas(cols, rows)
    thresh_canvas = BrailleCanvas(cols, rows)

    def _to_y(val: float) -> int:
        ratio = max(0.0, min(1.0, val / y_max)) if y_max > 0 else 0.0
        return int(round((1.0 - ratio) * (curve_canvas.px_h - 1)))

    # Pass 1: distinct dashed Braille threshold line (never OR'd onto active curve cells)
    thresh_y = _to_y(threshold_ms)
    thresh_canvas.draw_dashed_hline(thresh_y, step=3)

    # Pass 2: continuous Bresenham curve + optional faint area fill below curve
    col_peak = [0.0] * cols
    if clean:
        window = clean[-curve_canvas.px_w :]
        n = len(window)
        pts: list[tuple[int, int, float]] = []
        for idx, val in enumerate(window):
            x = int(round((idx / max(1, n - 1)) * (curve_canvas.px_w - 1))) if n > 1 else curve_canvas.px_w - 1
            y = _to_y(val)
            pts.append((x, y, val))

        # Track top curve y per sub-pixel column for clean stippled area fill
        subcol_top: dict[int, tuple[int, float]] = {}

        def _record_subcol(sx: int, sy: int, sval: float) -> None:
            prev = subcol_top.get(sx)
            if prev is None or sy < prev[0]:
                subcol_top[sx] = (sy, sval)
            c_idx = min(cols - 1, sx // 2)
            if sval > col_peak[c_idx]:
                col_peak[c_idx] = sval

        for i, (x, y, val) in enumerate(pts):
            curve_canvas.set_pixel(x, y)
            _record_subcol(x, y, val)
            if i > 0:
                px, py, pval = pts[i - 1]
                curve_canvas.draw_line(px, py, x, y)
                if x != px:
                    lo, hi = (px, x) if px < x else (x, px)
                    for sx in range(lo, hi + 1):
                        t = (sx - px) / (x - px)
                        sy = int(round(py + t * (y - py)))
                        sval = pval + t * (val - pval)
                        _record_subcol(sx, sy, sval)

        if area_fill:
            for sx, (top_y, _sval) in subcol_top.items():
                # Light stipple below the curve so the bright Bresenham line stands out crisply
                for fy in range(top_y + 2, fill_canvas.px_h):
                    if (sx + fy) % 2 == 0:
                        fill_canvas.set_pixel(sx, fy)
    else:
        # Clean bottom Braille baseline when truly zero samples exist yet
        curve_canvas.draw_dashed_hline(curve_canvas.px_h - 1, step=4)

    # Fixed-width right-aligned 7-char Y-axis gutter (`max`, `mid`, `0ms`)
    y_labels = [""] * rows
    y_labels[0] = f"{int(y_max):>5}ms"
    y_labels[rows // 2] = f"{int(y_max / 2):>5}ms"
    y_labels[-1] = "    0ms"

    rendered: list[Text] = []
    for r in range(rows):
        line = Text()
        has_lbl = bool(y_labels[r])
        line.append(f"{y_labels[r]:>7} ", style="#64748B")
        line.append("┤" if has_lbl else "│", style="#334155")
        for c in range(cols):
            cmask = curve_canvas._grid[r][c]
            fmask = fill_canvas._grid[r][c]
            tmask = thresh_canvas._grid[r][c]
            cval = col_peak[c]

            if cmask and clean:
                # Active continuous curve always takes priority (threshold never fragments it)
                ch = chr(BRAILLE_BASE | cmask)
                if cval > threshold_ms:
                    style = "bold #EF4444"
                elif cval >= threshold_ms * 0.70:
                    style = "bold #F59E0B"
                elif cval >= threshold_ms * 0.40:
                    style = "bold #22D3EE"
                else:
                    style = "bold #34D399"
                line.append(ch, style=style)
            elif tmask:
                # Distinct muted gray dashed threshold line on its own pass
                line.append(chr(BRAILLE_BASE | tmask), style="#475569")
            elif fmask and clean:
                # Faint shaded area below the active curve
                ch = chr(BRAILLE_BASE | fmask)
                if cval > threshold_ms:
                    style = "#7F1D1D"
                elif cval >= threshold_ms * 0.70:
                    style = "#78350F"
                else:
                    style = "#164E63"
                line.append(ch, style=style)
            elif cmask:
                line.append(chr(BRAILLE_BASE | cmask), style="#334155")
            else:
                line.append(" ")
        rendered.append(line)
    return rendered


def render_smooth_pulse_bar(tick: int, width: int = 16) -> Text:
    """Smooth animated Unicode block pulse bar (`░▓█▓░`) for actively executing tools."""
    bar = Text()
    pos = tick % max(1, width)
    for i in range(width):
        dist = min(abs(i - pos), width - abs(i - pos))
        if dist == 0:
            bar.append("█", style="bold #22D3EE")
        elif dist == 1:
            bar.append("▓", style="#22D3EE")
        elif dist == 2:
            bar.append("▒", style="#0E7490")
        else:
            bar.append("░", style="#334155")
    return bar


def format_log_event(ev: LogEvent) -> Text:
    color = STYLE_TO_HEX.get(ev.style, "#E2E8F0")
    line = Text()
    line.append(f"[{ev.timestamp}] ", style="#64748B")
    line.append(f"{ev.icon} ", style=f"bold {color}")
    line.append(f"[{ev.tag}] ", style=f"bold {color}")
    line.append(ev.message, style="#E2E8F0" if ev.style not in ("red", "dim") else color)
    return line


def format_incident_footer(incident: dict[str, Any] | None) -> Text:
    if not incident or not incident.get("incident_id"):
        return Text("No incident selected · press 'o' to probe or Enter on a finding for full evidence.", style="#64748B")
    ev_raw = incident.get("evidence")
    snippet = ev_raw.get("snippet", "") if isinstance(ev_raw, dict) else str(ev_raw or "")
    loc = str(incident.get("location") or incident.get("target") or "")
    tool = str(incident.get("tool_id") or "")
    seen = str(incident.get("last_seen") or "")
    t = Text()
    t.append(f"{incident['incident_id']} ", style="bold #22D3EE")
    t.append(f"[{tool}] ", style="#F59E0B")
    if loc:
        t.append(f"@ {loc} ", style="#94A3B8")
    if snippet:
        t.append(f"— {fit_text(snippet, 64, pad=False)} ", style="#E2E8F0")
    if seen:
        t.append(f"(last: {seen})", style="#64748B")
    return t


class CommandInput(Input):
    """Bottom command-bar Input with non-selecting focus and inline Tab autocomplete."""

    async def _on_key(self, event: events.Key) -> None:
        if event.key == "tab":
            event.prevent_default()
            event.stop()
            app = self.app
            if isinstance(app, FrugalTextualApp):
                completed = apply_textual_tab_completion(
                    self.value,
                    extra_ids=app.engine.autocomplete_ids(),
                )
                self.value = completed
                self.cursor_position = len(completed)
                app._update_autocomplete(completed)
            return
        if event.key == "escape":
            event.prevent_default()
            event.stop()
            self.value = ""
            app = self.app
            if isinstance(app, FrugalTextualApp):
                app.query_one("#autocomplete-popup", Static).remove_class("visible")
                app.query_one("#incident-list", ListView).focus()
            return
        await super()._on_key(event)


class IncidentItem(ListItem):
    """Selectable real incident ledger row."""

    def __init__(self, incident: dict[str, Any], rendered: Text) -> None:
        super().__init__(Static(rendered))
        self.incident = incident


class DetailModal(ModalScreen[None]):
    """Scrollable inspection modal with one-key/button full-details clipboard copy."""

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("enter", "close", "Close"),
        Binding("q", "close", "Close"),
        Binding("c", "copy_details", "Copy Full Details"),
    ]

    def __init__(self, title: str, lines: Sequence[str]) -> None:
        super().__init__()
        self._modal_title = title
        self._lines = list(lines)

    def compose(self) -> ComposeResult:
        box = Vertical(id="modal-box")
        box.border_title = f"[ {self._modal_title} ]"
        box.border_subtitle = "↑↓:scroll · [c] Copy Full Details · Shift+drag:select · Esc:close"
        with box:
            with VerticalScroll(id="modal-scroll"):
                yield Static("\n".join(self._lines), id="modal-content", markup=False)
            with Horizontal(id="modal-actions"):
                yield Button("[c] Copy Full Details", id="modal-copy-btn")
                yield Button("[Esc] Close", id="modal-close-btn")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "modal-copy-btn":
            self.action_copy_details()
        elif event.button.id == "modal-close-btn":
            self.action_close()

    def action_copy_details(self) -> None:
        payload = f"=== {self._modal_title} ===\n" + "\n".join(self._lines)
        ok, via = copy_text_to_clipboard(self.app, payload)
        if ok:
            self.app.notify(f"Copied full details to clipboard ({via})", severity="information", timeout=2.5)
        else:
            self.app.notify(f"Clipboard unavailable ({via}) — use Shift+drag to select", severity="warning", timeout=3.0)

    def action_close(self) -> None:
        self.dismiss(None)


class FrugalTextualApp(App[int]):
    """Live high-density cyber operations TUI for FRUGAL V1.4 (zero mock/demo paths)."""

    CSS_PATH = "textual_app.tcss"
    TITLE = "FRUGAL V1.4"
    ENABLE_COMMAND_PALETTE = False

    def __init__(self, ctx: TuiContext | None = None, *, ai_invoker: Any = None) -> None:
        super().__init__(ansi_color=True)
        self.ctx = ctx or TuiContext()
        self.engine = LiveTelemetryEngine(self.ctx)
        self._op_lock = threading.Lock()
        self._bg_stop = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self._last_incident_sig: list[tuple[str, str, str, int]] = []
        self._selected_incident: dict[str, Any] | None = None
        self._disk_refresh_ticks = 0

        # Opt-in AI Interpreter state (STRICTLY idle & hidden until user presses `a` or `/ai`)
        self._ai_invoker = ai_invoker or invoke_local_agent
        self._ai_visible: bool = False
        self._ai_running: bool = False
        self._ai_started_at: float | None = None
        self._ai_cancel_event: threading.Event | None = None
        self._ai_agent_override: str | None = None
        self._ai_agent_label: str = "auto"
        self._ai_text: str = ""
        self._ai_error: str | None = None
        self._ai_elapsed_s: float = 0.0
        self._ai_last_sig: tuple[int, int, int, str] | None = None
        self._ai_last_run_ts: float = 0.0

        # Wire all real backend callbacks into the thread-safe engine queue
        self.ctx.on_event = self._on_backend_event
        self.ctx.on_step = self._on_backend_step
        self.ctx.on_telemetry = self.engine.push_telemetry
        self.ctx.on_gate = self.engine.push_gate
        self.ctx.start_bg_prober = self._start_auto_loop
        self.ctx.stop_bg_prober = self._stop_auto_loop

    def compose(self) -> ComposeResult:
        with Horizontal(id="header-bar"):
            yield Static("", id="hdr-left")
            yield Static("", id="hdr-center-left")
            yield Static("", id="hdr-center-right")
            yield Static("", id="hdr-right")

        pane1 = Vertical(id="pane-telemetry", classes="panel")
        pane1.border_title = "[ ⚡ PROBE TELEMETRY & LIVE SWARM HEARTBEAT ]"
        pane1.border_subtitle = "o:once · p:auto · u:eval"
        with pane1:
            with Horizontal(id="telemetry-top"):
                yield Static("", id="oscilloscope-box")
                yield Static("", id="avatar-box")
            with VerticalScroll(id="swarm-scroll"):
                yield Static("", id="swarm-matrix")

        with Horizontal(id="mid-row"):
            pane2 = Vertical(id="pane-incidents", classes="panel")
            pane2.border_title = "[ 🛡 DEDUPLICATED INCIDENT LEDGER & VULNERABILITIES ]"
            pane2.border_subtitle = "↑↓:sel · Enter:detail"
            with pane2:
                yield Static("", id="incident-badges")
                yield ListView(id="incident-list")
                yield Static("", id="incident-footer")

            pane3 = Vertical(id="pane-arsenal", classes="panel")
            pane3.border_title = "[ ⚙ ARSENAL & SELF-IMPROVEMENT PIPELINE (IGM) ]"
            pane3.border_subtitle = "u:eval"
            with pane3:
                with VerticalScroll(id="arsenal-scroll"):
                    yield Static("", id="arsenal-body")

        pane_ai = Vertical(id="pane-ai", classes="panel")
        pane_ai.border_title = "[ ✳ AI INTERPRETER · via auto ]"
        pane_ai.border_subtitle = "r:refresh · c:copy · a:close"
        with pane_ai:
            with VerticalScroll(id="ai-scroll"):
                yield Static("", id="ai-body")

        pane4 = Vertical(id="pane-events", classes="panel")
        pane4.border_title = "[ 📡 LIVE EVENT STREAM & AUTONOMOUS ACTION LOG ]"
        pane4.border_subtitle = "a:AI · c:copy · C/y:diag · e:errors · Shift+drag:select"
        with pane4:
            yield RichLog(id="event-log", highlight=False, markup=False, auto_scroll=True, wrap=True)

        popup = Static("", id="autocomplete-popup")
        popup.border_title = "[ Tab: complete ]"
        yield popup

        with Horizontal(id="command-bar"):
            yield Static("frugal > ", id="cmd-prefix")
            yield CommandInput(
                placeholder="('/' cmds • 'o' once • 'p' auto • 'a' AI • 'u' upgrade • 'c' copy • 'C'/'y' diag • 'e' errors • 'q' quit)",
                id="cmd-input",
                select_on_focus=False,
            )

    def on_mount(self) -> None:
        self._render_all()
        self._flush_event_log()
        self.query_one("#incident-list", ListView).focus()
        self._check_sandbox_worker()
        self.set_interval(0.25, self._on_tick)

    def on_unmount(self) -> None:
        self._bg_stop.set()
        if self._ai_cancel_event is not None:
            self._ai_cancel_event.set()

    @work(thread=True)
    def _check_sandbox_worker(self) -> None:
        self.engine.check_sandbox_health()

    # --- Thread-safe backend callbacks ---

    def _on_backend_event(self, message: str) -> None:
        low = message.lower()
        if (
            (message.startswith("✖ ") and " error (" in message)
            or (message.startswith("⏱ ") and " timeout (" in message)
            or (message.startswith("📦 ") and "MISSING_IMAGE" in message)
        ):
            # Already captured by `tool_done` telemetry event
            return
        if "missing_image" in low:
            self.engine.push_log("📦", "MISSING_IMAGE", message, "amber")
        elif "timeout" in low or "timed out" in low:
            self.engine.push_log("⏱", "TIMEOUT", message, "amber")
        elif any(k in low for k in ("error", "fail", "block", "traceback", "exception")):
            self.engine.push_log("✖", "BACKEND", message, "red", full_error=message)
        elif any(k in low for k in ("finding", "incident", "inc-")):
            self.engine.push_log("★", "FINDING", message, "amber")
        elif "igm" in low or "upgrade" in low:
            self.engine.push_log("⚡", "IGM", message, "yellow")
        elif "iem" in low or "gate" in low or "harness" in low:
            self.engine.push_log("⚙", "HARNESS", message, "yellow")
        elif any(k in low for k in ("deploy", "done", "approv", "pass")):
            self.engine.push_log("✔", "SWARM", message, "green")
        else:
            self.engine.push_log("▶", "SWARM", message, "cyan")

    def _on_backend_step(self, arsenal_id: str, label: str) -> None:
        self.ctx.active_arsenal_id = arsenal_id
        self.ctx.active_step_label = label
        self.ctx.phase = "probing"
        self.ctx.phase_subtitle = f"{arsenal_id}: {label}"

    # --- Continuous autonomous loop (`p` / `/probe start`) ---

    def _start_auto_loop(self, interval: int, target: str | None) -> str:
        if self._bg_thread and self._bg_thread.is_alive():
            return "Continuous autonomous loop already running."
        self._bg_stop.clear()
        self.engine.continuous_running = True
        self.ctx.phase = "probing"
        self.ctx.phase_subtitle = f"auto loop ({interval}s)"

        def _loop() -> None:
            last_logged_cb_key: tuple[float | None, int] | None = None
            while not self._bg_stop.is_set():
                # Check persisted CB state BEFORE acquiring lock so we never spam logs during cooldown
                cur_state = probe_loop.load_probe_state(self.ctx.probe_state_path)
                cb = probe_loop.get_circuit_breaker_status(cur_state)
                if cur_state.get("circuit_open"):
                    if cb["manual_resume"]:
                        self.engine.push_log(
                            "✖",
                            "CIRCUIT BREAKER",
                            f"PAUSED (MANUAL RESUME) after {cb['retry_count']}/{cb['max_retries']} failed recovery probes. Press 'o' or run '/cb reset'.",
                            "red",
                        )
                        break
                    if cb["state"] == "OPEN" and cb["cooldown_remaining_s"] > 0:
                        cb_key = (cb["opened_at"], cb["retry_count"])
                        if cb_key != last_logged_cb_key:
                            last_logged_cb_key = cb_key
                            self.engine.push_log(
                                "⏱",
                                "CIRCUIT BREAKER",
                                f"CB OPEN ({(cb['trip_kind'] or 'fault').upper()}) — cooling down {cb['cooldown_remaining_s']}s before HALF-OPEN recovery probe (retry {cb['retry_count']}/{cb['max_retries']}).",
                                "amber",
                            )
                        self._bg_stop.wait(1.0)
                        continue

                wait_s = max(2, interval)
                if self._op_lock.acquire(blocking=False):
                    should_break = False
                    try:
                        # 1. Execute one real rotating probe pass (or HALF-OPEN lightweight recovery probe)
                        outcome = probe_loop.run_probe_pass(
                            target=target,
                            state_path=self.ctx.probe_state_path,
                            scope_path=self.ctx.scope_path,
                            default_dir=self.ctx.arsenal_default_dir,
                            live_dir=self.ctx.arsenal_live_dir,
                            ledger_path=self.ctx.ledger_path,
                            candidates_dir=self.ctx.candidates_dir,
                            executor=self.ctx.probe_executor,
                            on_event=self._on_backend_event,
                            on_step=self._on_backend_step,
                            on_telemetry=self.engine.push_telemetry,
                        )
                        record_outcome_metrics(self.ctx, outcome)
                        self.engine.ingest_probe_outcome(outcome)
                        res = outcome.get("result") or {}
                        if outcome.get("circuit_open"):
                            if outcome.get("manual_resume"):
                                should_break = True
                            else:
                                wait_s = 1
                        elif res.get("blocked"):
                            self.engine.push_log("✖", "SCOPE", str(res.get("error")), "red", full_error=str(res.get("error")))
                            should_break = True
                        else:
                            last_logged_cb_key = None
                            st = outcome.get("state") or {}
                            self.engine.push_log(
                                "✔",
                                "PROBE",
                                f"Pass #{st.get('pass_count', '?')} ({res.get('item_id')} · {st.get('last_angle')}) complete",
                                "green",
                            )

                            # 2. Advance orchestrator/run_cycle.py jobs (only if findings/upgrades exist & not stopped)
                            if not self._bg_stop.is_set() and orchestrator_cycle.discover_findings(self.ctx.candidates_dir):
                                self.ctx.phase = "cycle"
                                buf = io.StringIO()
                                try:
                                    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                                        orchestrator_cycle.run_cycle(
                                            probe_first=False,
                                            state_path=self.ctx.orchestrator_state_path,
                                            candidates_dir=self.ctx.candidates_dir,
                                            approvals_dir=self.ctx.approvals_dir,
                                            post_deploy_verify=False,
                                        )
                                    for ln in buf.getvalue().splitlines()[:6]:
                                        if ln.strip():
                                            self.engine.push_log("⚙", "CYCLE", ln.strip(), "cyan")
                                except Exception:
                                    tb = traceback.format_exc()
                                    self.engine.push_log("✖", "CYCLE", tb.splitlines()[-1], "red", full_error=tb)
                                self.ctx.phase = "probing"
                    except Exception:
                        tb = traceback.format_exc()
                        self.engine.push_log("✖", "AUTO", tb.splitlines()[-1], "red", full_error=tb)
                    finally:
                        self.ctx.active_arsenal_id = None
                        self.ctx.active_step_label = ""
                        self._op_lock.release()
                    if should_break:
                        break
                self._bg_stop.wait(wait_s)
            self.engine.continuous_running = False
            self.ctx.phase = "idle"
            self.ctx.active_arsenal_id = None
            self.ctx.active_step_label = ""

        self._bg_thread = threading.Thread(target=_loop, daemon=True, name="frugal-auto-loop")
        self._bg_thread.start()
        self.engine.push_log("▶", "AUTO", f"Continuous probe + orchestrator loop started (interval={interval}s).", "cyan")
        return f"Continuous autonomous loop started (every {interval}s)."

    def _stop_auto_loop(self) -> str:
        if not (self._bg_thread and self._bg_thread.is_alive()):
            self.engine.continuous_running = False
            return "Continuous autonomous loop is not running."
        self._bg_stop.set()
        self.engine.continuous_running = False
        self.ctx.phase = "idle"
        self.engine.push_log("ℹ", "AUTO", "Stopping continuous autonomous loop...", "amber")
        return "Stopping continuous autonomous loop."

    # --- 4Hz Reactive UI Tick ---

    def _on_tick(self) -> None:
        self.engine.step_tick()
        self._disk_refresh_ticks += 1
        if self._disk_refresh_ticks >= 12:
            self._disk_refresh_ticks = 0
            self.engine.refresh_from_disk()
        self._render_all()
        self._flush_event_log()

    # --- Rendering ---

    def _render_all(self) -> None:
        self._render_header()
        self._render_telemetry_pane()
        self._render_incidents_pane()
        self._render_arsenal_pane()
        if self._ai_visible:
            self._render_ai_pane()

    # --- Opt-in Local CLI AI Interpreter ---

    def _ai_state_sig(self) -> tuple[int, int, int, str]:
        return (
            self.engine.sweeps,
            len(self.engine.incidents),
            len(self.engine.error_details),
            self.engine.circuit_state,
        )

    def _ai_is_focused(self) -> bool:
        ai_pane = self.query_one("#pane-ai", Vertical)
        ai_scroll = self.query_one("#ai-scroll", VerticalScroll)
        return self.focused in (ai_pane, ai_scroll)

    def _render_ai_pane(self) -> None:
        pane = self.query_one("#pane-ai", Vertical)
        agent_lbl = self._ai_agent_label or "auto"
        pane.border_title = f"[ ✳ AI INTERPRETER · via {agent_lbl} ]"
        pane.border_subtitle = "r:refresh · c:copy · a:close"
        body_w = self.query_one("#ai-body", Static)

        if self._ai_running:
            glyph = CLAUDE_GLYPHS[self.engine.tick % len(CLAUDE_GLYPHS)]
            elapsed = int(max(0.0, time.monotonic() - (self._ai_started_at or time.monotonic())))
            t = Text()
            t.append(f" {glyph} ", style="bold #22D3EE" if (self.engine.tick // 2) % 2 == 0 else "bold #34D399")
            t.append(f"Interpreting live Frugal state via `{agent_lbl}`... ({elapsed}s)\n", style="bold #E2E8F0")
            t.append("   Running non-interactive read-only local CLI in background (probes stay live).", style="#64748B")
            body_w.update(t)
            return

        if self._ai_error:
            t = Text()
            t.append(" ✖ ", style="bold #EF4444")
            t.append(f"{self._ai_error}\n", style="#FCA5A5")
            t.append("   Press 'r' to retry, '/ai <claude|agy|codex|gemini>' to switch CLI, or 'a' to close.", style="#64748B")
            body_w.update(t)
            return

        if self._ai_text:
            t = Text()
            for idx, ln in enumerate(self._ai_text.splitlines()):
                stripped = ln.strip()
                if stripped.startswith(("1.", "2.", "3.", "What's Happening", "Key Risks", "Recommended Next")):
                    t.append(ln, style="bold #22D3EE")
                elif stripped.startswith(("-", "•", "*")):
                    t.append(ln, style="#E2E8F0")
                else:
                    t.append(ln, style="#CBD5E1")
                if idx < len(self._ai_text.splitlines()) - 1:
                    t.append("\n")
            t.append(f"\n  — interpreted via {agent_lbl} in {self._ai_elapsed_s:.1f}s (press 'r' to refresh, 'c' to copy)", style="#64748B")
            body_w.update(t)
            return

        body_w.update(Text(" Press 'r' to interpret the current live Frugal snapshot.", style="#64748B"))

    def _toggle_ai_panel(self, *, force_open: bool = False, force_refresh: bool = False, agent_override: str | None = None) -> None:
        pane = self.query_one("#pane-ai", Vertical)
        if agent_override:
            self._ai_agent_override = agent_override

        if self._ai_visible and not force_open and not force_refresh:
            # Close panel & cancel any in-flight CLI cleanly without touching running probes
            self._ai_visible = False
            if self._ai_cancel_event is not None:
                self._ai_cancel_event.set()
            self._ai_running = False
            pane.remove_class("visible")
            self.query_one("#incident-list", ListView).focus()
            return

        # Open panel (opt-in!)
        self._ai_visible = True
        pane.add_class("visible")
        self.query_one("#ai-scroll", VerticalScroll).focus()

        resolved_name, _detail = resolve_agent(self._ai_agent_override)
        self._ai_agent_label = resolved_name or (self._ai_agent_override or "none")

        stale = (
            not self._ai_text
            or self._ai_error is not None
            or self._ai_last_sig != self._ai_state_sig()
            or (time.monotonic() - self._ai_last_run_ts) > 60.0
        )
        if force_refresh or (not self._ai_running and stale):
            self._trigger_ai_interpretation()
        else:
            self._render_ai_pane()

    def _trigger_ai_interpretation(self) -> None:
        if self._ai_cancel_event is not None:
            self._ai_cancel_event.set()
        cancel_ev = threading.Event()
        self._ai_cancel_event = cancel_ev
        self._ai_running = True
        self._ai_started_at = time.monotonic()
        self._ai_error = None

        resolved_name, _detail = resolve_agent(self._ai_agent_override)
        self._ai_agent_label = resolved_name or (self._ai_agent_override or "none")
        snapshot = build_live_snapshot(self.engine, max_events=20)
        sig = self._ai_state_sig()
        self._render_ai_pane()
        self._run_ai_worker(snapshot, self._ai_agent_override, cancel_ev, sig)

    @work(thread=True)
    def _run_ai_worker(
        self,
        snapshot: str,
        agent_override: str | None,
        cancel_ev: threading.Event,
        sig: tuple[int, int, int, str],
    ) -> None:
        res: AgentResult = self._ai_invoker(
            SYSTEM_PROMPT,
            snapshot,
            agent=agent_override,
            cancel_event=cancel_ev,
        )
        if cancel_ev.is_set() or res.cancelled:
            return
        try:
            self.call_from_thread(self._apply_ai_result, res, sig)
        except RuntimeError:
            pass

    def _apply_ai_result(self, res: AgentResult, sig: tuple[int, int, int, str]) -> None:
        self._ai_running = False
        self._ai_started_at = None
        self._ai_agent_label = res.agent
        self._ai_elapsed_s = res.elapsed_s
        if res.ok:
            self._ai_text = res.text
            self._ai_error = None
            self._ai_last_sig = sig
            self._ai_last_run_ts = time.monotonic()
        else:
            self._ai_error = res.error or "Local AI agent failed."
        if self._ai_visible:
            self._render_ai_pane()

    def _render_header(self) -> None:
        e = self.engine
        left = Text()
        left.append(f"{e.version} • ", style="bold #22D3EE")
        if e.scope_status == "OK":
            left.append(f"Target: {e.target_display} ", style="#22D3EE")
            sb_style = "#22C55E" if e.sandbox_ok else ("#EF4444" if e.sandbox_ok is False else "#64748B")
            left.append(f"({e.sandbox_detail})", style=sb_style)
        else:
            left.append(f"Target: {e.target_display} ", style="bold #EF4444")
            left.append(f"[{e.scope_status} / HALTED]", style="bold #EF4444")
        self.query_one("#hdr-left", Static).update(left)

        cl = Text()
        iem_style = "bold #22C55E" if e.iem_ok else "bold #EF4444"
        iem_lbl = f"SEALED ({e.iem_intact}/{e.iem_total})" if e.iem_ok else f"ALERT ({e.iem_intact}/{e.iem_total})"
        if e.circuit_state == "PAUSED" or e.circuit_manual_resume:
            cb_style, cb_lbl = "bold #EF4444", "PAUSED (MANUAL RESUME)"
        elif e.circuit_state == "OPEN":
            kind_lbl = (e.circuit_trip_kind or "TRIPPED").upper()
            cd_str = f" · {e.circuit_cooldown_remaining_s}s" if e.circuit_cooldown_remaining_s > 0 else ""
            cb_style = "bold #F59E0B" if e.circuit_trip_kind == "latency" else "bold #EF4444"
            cb_lbl = f"OPEN ({kind_lbl}{cd_str})"
        elif e.circuit_state == "HALF-OPEN":
            cb_style, cb_lbl = "bold #FACC15", "HALF-OPEN (RETRY)"
        else:
            cb_style, cb_lbl = "bold #22C55E", "CLOSED (NOMINAL)"
        cl.append("IEM: ", style="#94A3B8")
        cl.append(iem_lbl, style=iem_style)
        cl.append(" • CB: ", style="#64748B")
        cl.append(cb_lbl, style=cb_style)
        cl.append(f" • CYCLE #{e.cycle_no}", style="bold #F59E0B")
        self.query_one("#hdr-center-left", Static).update(cl)

        cr = Text()
        rps = e.measured_rps()
        ratio = (rps / e.rps_cap) if e.rps_cap > 0 else 0.0
        meter = render_block_meter(rps, e.rps_cap, width=8)
        rate_style = "#EF4444" if ratio >= 0.9 else ("#F59E0B" if ratio >= 0.7 else ("#22C55E" if rps > 0 else "#64748B"))
        cr.append("RATE: ", style="#94A3B8")
        cr.append(f"{rps:.1f}/{e.rps_cap:.1f} RPS ", style=f"bold {rate_style}")
        cr.append(meter, style=rate_style)
        self.query_one("#hdr-center-right", Static).update(cr)

        right = Text()
        hpct = e.health_pct()
        hpct_str = f"{hpct}%" if hpct is not None else "--"
        hpct_style = "#64748B" if hpct is None else ("bold #22C55E" if hpct >= 80 else ("bold #F59E0B" if hpct >= 50 else "bold #EF4444"))
        is_busy = bool(e.active_tool_id or e.continuous_running or e.igm.running or self.ctx.phase != "idle")
        blink_on = (e.tick // 2) % 2 == 0
        if e.scope_status != "OK":
            dot, state_lbl, st_style = ("●" if blink_on else "○"), "HALTED", "bold #EF4444"
        elif e.circuit_state == "PAUSED" or e.circuit_manual_resume:
            dot, state_lbl, st_style = ("●" if blink_on else "○"), "PAUSED", "bold #EF4444"
        elif e.circuit_state == "OPEN" and e.circuit_trip_kind == "latency":
            dot, state_lbl, st_style = ("●" if blink_on else "○"), "PAUSED", "bold #F59E0B"
        elif e.circuit_state == "OPEN":
            dot, state_lbl, st_style = ("●" if blink_on else "○"), "HALTED", "bold #EF4444"
        elif e.circuit_state == "HALF-OPEN":
            dot, state_lbl, st_style = ("●" if blink_on else "○"), "RECOVERING", "bold #FACC15"
        elif is_busy:
            dot, state_lbl, st_style = ("●" if blink_on else "○"), "ACTIVE", "bold #22C55E"
        else:
            dot, state_lbl, st_style = "●", "IDLE", "#64748B"
        right.append(f"HEALTH: {hpct_str} ", style=hpct_style)
        right.append(f"{dot} {state_lbl}", style=st_style)
        right.append(f" • {time.strftime('%H:%M:%S')}", style="#94A3B8")
        self.query_one("#hdr-right", Static).update(right)

    def _render_telemetry_pane(self) -> None:
        e = self.engine
        osc_widget = self.query_one("#oscilloscope-box", Static)
        avail_w = max(24, (osc_widget.size.width or 74) - 10)
        avail_h = max(6, (osc_widget.size.height or 8) - 1)
        lats = e.graph_latencies()
        wave_lines = render_latency_oscilloscope(
            lats,
            cols=avail_w,
            rows=avail_h,
            threshold_ms=float(probe_loop.DEFAULT_MAX_LATENCY_MS),
            area_fill=True,
        )

        avg_ms = e.avg_latency_ms()
        running_n, total_n = e.running_tool_count()
        sub = Text()
        sub.append("  AVG: ", style="#64748B")
        sub.append(f"{avg_ms}ms" if avg_ms is not None else "--", style="bold #FACC15" if avg_ms is not None else "#64748B")
        sub.append(" │ ", style="#334155")
        sub.append(f"{e.probes_in_60s()} probes/60s ({len(lats)} pts)", style="bold #22D3EE" if lats else "#64748B")
        sub.append(" │ ", style="#334155")
        sub.append(f"THRESH: {probe_loop.DEFAULT_MAX_LATENCY_MS}ms", style="#92400E")
        sub.append(" │ ", style="#334155")
        sub.append(f"EXEC: {running_n}/{total_n}", style="bold #22C55E" if running_n else "#64748B")

        osc_text = Text()
        for wl in wave_lines:
            osc_text.append_text(wl)
            osc_text.append("\n")
        osc_text.append_text(sub)
        osc_widget.update(osc_text)

        # Claude-Code-style minimal animated status widget & real counters
        av_widget = self.query_one("#avatar-box", Static)
        phase_label, detail_line, tone, _elapsed_s = e.status_widget_state()
        is_active = tone != "idle"
        pulse_phase = (e.tick // 2) % 2 == 0
        glyph = CLAUDE_GLYPHS[e.tick % len(CLAUDE_GLYPHS)] if is_active else ("·" if (e.tick // 6) % 2 == 0 else "✢")

        if tone == "probe":
            glyph_style = "bold #22D3EE" if pulse_phase else "bold #22C55E"
            phase_style = "bold #22D3EE" if pulse_phase else "bold #34D399"
            detail_style = "#E2E8F0"
        elif tone == "igm":
            glyph_style = "bold #F59E0B" if pulse_phase else "bold #FACC15"
            phase_style = "bold #FACC15"
            detail_style = "#FDE68A"
        elif tone == "alert":
            glyph_style = "bold #EF4444" if pulse_phase else "bold #F97316"
            phase_style = "bold #EF4444"
            detail_style = "#FCA5A5"
        else:
            glyph_style = "#64748B"
            phase_style = "bold #94A3B8"
            detail_style = "#64748B"

        max_detail_w = max(20, (av_widget.size.width or 38) - 6)
        av = Text()
        av.append(f"  {glyph}  ", style=glyph_style)
        av.append(f"{phase_label}\n", style=phase_style)
        av.append(f"     {fit_text(detail_line, max_detail_w, pad=False)}\n", style=detail_style)
        av.append("  ────────────────────────────────\n", style="#334155")
        av.append("  SWEEPS: ", style="#64748B")
        av.append(f"#{e.sweeps}", style="bold #FACC15" if e.sweeps else "#64748B")
        av.append(" | PROBES: ", style="#64748B")
        av.append(f"{e.probes_total}", style="bold #22D3EE" if e.probes_total else "#64748B")
        av.append(" | PASS: ", style="#64748B")
        av.append(f"{e.probes_pass}\n", style="bold #22C55E" if e.probes_pass else "#64748B")
        av.append("  ERR: ", style="#64748B")
        av.append(f"{e.probes_err}", style="bold #EF4444" if e.probes_err else "#64748B")
        av.append(" | INCIDENTS: ", style="#64748B")
        av.append(f"{len(e.incidents)}", style="bold #F59E0B" if e.incidents else "#64748B")
        av.append(" | ERRORS: ", style="#64748B")
        av.append(f"{len(e.error_details)}", style="bold #EF4444" if e.error_details else "#64748B")
        av_widget.update(av)

        # Dynamic Swarm Tool Status Matrix with smooth Unicode block bars (no ASCII `.` / `|`)
        mat_widget = self.query_one("#swarm-matrix", Static)
        mat = Text()
        tools: list[SwarmToolState] = list(e.tool_states.values())
        if not tools:
            mat.append("No arsenal items registered in arsenal/live/.", style="#64748B")
        else:
            spin = SPINNER_FRAMES[e.tick % len(SPINNER_FRAMES)]
            pulse_bar = render_smooth_pulse_bar(e.tick, width=16)
            for idx, tool in enumerate(tools):
                if tool.status == "EXECUTING":
                    mat.append(f" {spin} ", style="bold #22D3EE")
                    mat.append(f"{fit_text(tool.tool_id, 28)} ", style="bold #FFFFFF")
                    mat.append_text(pulse_bar)
                    mat.append(" EXECUTING ", style="bold #22D3EE")
                    detail = tool.step_label or tool.target_endpoint
                    if detail:
                        mat.append(f"· {detail}", style="#94A3B8")
                elif tool.status == "COMPLETE":
                    mat.append(" ✔ ", style="bold #22C55E")
                    mat.append(f"{fit_text(tool.tool_id, 28)} ", style="bold #E2E8F0")
                    mat.append("████████████████", style="#22C55E")
                    mat.append(" COMPLETE  ", style="bold #22C55E")
                    parts = []
                    if tool.elapsed_ms is not None:
                        parts.append(f"{tool.elapsed_ms}ms")
                    parts.append(f"{tool.findings_count} finding(s)")
                    if tool.target_endpoint:
                        parts.append(tool.target_endpoint)
                    mat.append("· " + " · ".join(parts), style="#94A3B8")
                elif tool.status == "TIMEOUT":
                    mat.append(" ⏱ ", style="bold #F59E0B")
                    mat.append(f"{fit_text(tool.tool_id, 28)} ", style="bold #F59E0B")
                    mat.append("━━━━━━━━────────", style="#F59E0B")
                    mat.append(" TIMEOUT   ", style="bold #F59E0B")
                    mat.append(f"· {tool.error_summary or 'bounded timeout reached'}", style="#F59E0B")
                elif tool.status == "MISSING_IMAGE":
                    mat.append(" 📦 ", style="bold #F59E0B")
                    mat.append(f"{fit_text(tool.tool_id, 28)} ", style="bold #F59E0B")
                    mat.append("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄", style="#F59E0B")
                    mat.append(" MISSING_IMAGE ", style="bold #F59E0B")
                    mat.append(f"· {tool.error_summary or 'docker pull <image>'}", style="#FDE68A")
                elif tool.status == "ERROR":
                    mat.append(" ✖ ", style="bold #EF4444")
                    mat.append(f"{fit_text(tool.tool_id, 28)} ", style="bold #EF4444")
                    mat.append("▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓", style="#EF4444")
                    mat.append(" ERROR     ", style="bold #EF4444")
                    mat.append(f"· {tool.error_summary or 'execution failed'}", style="#EF4444")
                else:
                    mat.append(" ◌ ", style="#475569")
                    mat.append(f"{fit_text(tool.tool_id, 28)} ", style="#64748B")
                    mat.append("░░░░░░░░░░░░░░░░", style="#334155")
                    mat.append(" PENDING   ", style="#64748B")
                    mat.append(f"· {tool.kind} ({tool.source} v{tool.version})", style="#475569")
                if idx < len(tools) - 1:
                    mat.append("\n")
        mat_widget.update(mat)

    def _render_incidents_pane(self) -> None:
        e = self.engine
        c = e.severity_counts()
        badges = Text()
        badges.append(f"[CRIT: {c['critical']}]", style="bold #EF4444" if c["critical"] else "#475569")
        badges.append("  ")
        badges.append(f"[HIGH: {c['high']}]", style="bold #F97316" if c["high"] else "#475569")
        badges.append("  ")
        badges.append(f"[MED: {c['medium']}]", style="bold #F59E0B" if c["medium"] else "#475569")
        badges.append("  ")
        badges.append(f"[LOW: {c['low']}]", style="bold #22D3EE" if c["low"] else "#475569")
        badges.append("  ")
        badges.append(f"[OPEN: {c['open']}]", style="#CBD5E1" if c["open"] else "#475569")
        badges.append("  ")
        badges.append(f"[MITIGATED: {c['mitigated']}]", style="bold #15803D" if c["mitigated"] else "#475569")
        self.query_one("#incident-badges", Static).update(badges)

        sig = [
            (
                str(inc.get("incident_id", "")),
                str(inc.get("severity", "")),
                str(inc.get("status", "")),
                int(inc.get("occurrence_count", 1)),
            )
            for inc in e.incidents
        ]
        lv = self.query_one("#incident-list", ListView)
        if sig != self._last_incident_sig:
            prev_idx = lv.index or 0
            lv.clear()
            if not e.incidents:
                empty_txt = Text("  0 incidents recorded — press 'o' to run a live probe pass.", style="#64748B")
                lv.append(IncidentItem({}, empty_txt))
                self._selected_incident = None
            else:
                for inc in e.incidents:
                    sev = str(inc.get("severity", "info")).lower()
                    sev_short = SEVERITY_SHORT.get(sev, sev[:4].upper())
                    sev_style = SEVERITY_COLORS.get(sev, "#94A3B8")
                    iid = str(inc.get("incident_id", "INC-?"))
                    title = str(inc.get("title", ""))
                    status = str(inc.get("status", "open")).upper()
                    occ = int(inc.get("occurrence_count", 1))
                    tool = str(inc.get("tool_id", ""))
                    loc = str(inc.get("location") or inc.get("target") or "")
                    row = Text()
                    row.append(f"[{sev_short}] ", style=sev_style)
                    row.append(f"{iid} ", style="bold #CBD5E1")
                    row.append("• ", style="#475569")
                    row.append(f"{title} ", style="#E2E8F0")
                    if tool or loc:
                        row.append(f"({tool} @ {loc}) ", style="#64748B")
                    st_color = "#15803D" if status == "MITIGATED" else ("#EF4444" if sev == "critical" else "#F59E0B")
                    row.append(f"[{status} x{occ}]", style=f"bold {st_color}")
                    lv.append(IncidentItem(inc, row))
                clamped = min(prev_idx, len(e.incidents) - 1)
                lv.index = clamped
                self._selected_incident = e.incidents[clamped]
            self._last_incident_sig = sig

        self.query_one("#incident-footer", Static).update(format_incident_footer(self._selected_incident))

    def _render_arsenal_pane(self) -> None:
        e = self.engine
        body = Text()

        # Real 4-Gate Pipeline Header
        stage_labels = ["1:Policy/AST", "2:Scope", "3:Sandbox", "4:Signal"]
        for idx, lbl in enumerate(stage_labels):
            gate = e.igm.gates[idx] if idx < len(e.igm.gates) else None
            st = gate.status if gate else "PENDING"
            if st == "PASSED":
                color = "bold #22C55E"
            elif st == "RUNNING":
                color = "bold #FACC15"
            elif st == "FAILED":
                color = "bold #EF4444"
            else:
                color = "#64748B"
            body.append(f"[{lbl}]", style=color)
            if idx < len(stage_labels) - 1:
                body.append(" ", style="#334155")
        body.append("\n")

        # Real Arsenal Registry list
        if not e.arsenal_items:
            body.append("[ARS] No arsenal items loaded\n", style="#64748B")
        else:
            for item in e.arsenal_items:
                aid = item["id"]
                src = str(item.get("source") or "default")
                ver = str(item.get("version") or "1.0.0")
                tst = e.tool_states.get(aid)
                run_st = tst.status if tst else "PENDING"
                if run_st == "EXECUTING":
                    st_hex = "#FACC15"
                elif run_st == "COMPLETE":
                    st_hex = "#22C55E"
                elif run_st == "TIMEOUT":
                    st_hex = "#F59E0B"
                elif run_st == "MISSING_IMAGE":
                    st_hex = "#F97316"
                elif run_st == "ERROR":
                    st_hex = "#EF4444"
                else:
                    st_hex = "#64748B"
                src_badge = "upgraded" if src == "upgraded" else "def"
                body.append("[ARS] ", style="bold #22D3EE")
                body.append(f"{aid} ", style="#CBD5E1")
                body.append(f"({src_badge} v{ver}) ", style="#22C55E" if src == "upgraded" else "#64748B")
                body.append("-> ", style="#475569")
                body.append(f"{run_st}\n", style=f"bold {st_hex}")

        # Real Self-Improvement Loop (IGM) section
        body.append("--- [ SELF-IMPROVEMENT LOOP (IGM) ] ---\n", style="bold #F59E0B")
        if e.igm.request_id:
            body.append("[UPG] ", style="bold #FACC15")
            body.append(f"{e.igm.request_id}", style="bold #FACC15")
            if e.igm.friction_type:
                body.append(f" [{e.igm.friction_type} -> {e.igm.target_arsenal_id}]", style="#94A3B8")
            body.append("\n")
        else:
            body.append("[UPG] No pending upgrade request\n", style="#64748B")

        for idx, g in enumerate(e.igm.gates):
            branch = "└─" if idx == len(e.igm.gates) - 1 else "├─"
            body.append(f"{branch} Gate {g.gate_no}: {g.name} ", style="#CBD5E1")
            if g.status == "PASSED":
                body.append("[✔ PASSED] ", style="bold #22C55E")
            elif g.status == "RUNNING":
                body.append("[▶ RUNNING...] ", style="bold #FACC15")
            elif g.status == "FAILED":
                body.append("[✖ FAILED] ", style="bold #EF4444")
            else:
                body.append("[· PENDING] ", style="#64748B")
            body.append(f"{g.detail}\n", style="#94A3B8")

        if e.igm.running:
            b_style = "bold #000000 on #F59E0B" if (e.tick // 2) % 2 == 0 else "bold #FACC15"
        elif e.igm.verdict_status == "approved_for_human_review":
            b_style = "bold #22C55E"
        elif e.igm.verdict_status == "rejected":
            b_style = "bold #EF4444"
        else:
            b_style = "#64748B"
        body.append(f"{e.igm.banner}\n", style=b_style)

        # Real Deploy Actor & Orchestrator status
        if e.last_deploy:
            did = e.last_deploy.get("deploy_id", "?")
            vid = e.last_deploy.get("verdict_id", "?")
            dat = str(e.last_deploy.get("deployed_at", ""))[:19]
            body.append(f"[DEP] Last deploy: {did} ({vid} @ {dat})\n", style="#22D3EE")
        else:
            body.append("[DEP] No deployments recorded\n", style="#475569")
        body.append(f"[ORC] Jobs: {e.orch_jobs_summary}", style="#64748B")

        self.query_one("#arsenal-body", Static).update(body)

    def _flush_event_log(self) -> None:
        new_events = self.engine.drain_events()
        if not new_events:
            return
        log = self.query_one("#event-log", RichLog)
        for ev in new_events:
            log.write(format_log_event(ev))

    # --- Interactions & Hotkeys ---

    def _input_is_focused(self) -> bool:
        return self.focused is self.query_one("#cmd-input", Input)

    def _update_autocomplete(self, raw: str) -> None:
        popup = self.query_one("#autocomplete-popup", Static)
        matches = match_textual_autocomplete(raw, extra_ids=self.engine.autocomplete_ids())
        if not matches:
            popup.remove_class("visible")
            return
        txt = Text()
        for i, (tok, desc) in enumerate(matches[:7]):
            txt.append(f"{fit_text(tok, 18)} ", style="bold #22D3EE")
            txt.append(desc, style="#94A3B8")
            if i < min(len(matches), 7) - 1:
                txt.append("\n")
        popup.update(txt)
        popup.add_class("visible")

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "cmd-input":
            self._update_autocomplete(event.value)

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        item = event.item
        if isinstance(item, IncidentItem) and item.incident.get("incident_id"):
            self._selected_incident = item.incident
        else:
            self._selected_incident = None
        self.query_one("#incident-footer", Static).update(format_incident_footer(self._selected_incident))

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        item = event.item
        if isinstance(item, IncidentItem) and item.incident.get("incident_id"):
            iid = str(item.incident.get("incident_id", "Incident"))
            self.push_screen(DetailModal(f"Incident {iid}", json.dumps(item.incident, indent=2).splitlines()))

    def _open_errors_modal(self) -> None:
        if not self.engine.error_details:
            self.push_screen(DetailModal("Runtime Errors & Tracebacks", ["No runtime errors captured in this session."]))
            return
        lines: list[str] = []
        for err in reversed(list(self.engine.error_details.values())):
            lines.append(f"=== {err['id']} [{err['timestamp']}] [{err['tag']}] ===")
            lines.append(err["detail"])
            lines.append("")
        self.push_screen(DetailModal(f"Captured Errors ({len(self.engine.error_details)})", lines))

    def on_key(self, event: events.Key) -> None:
        if isinstance(self.screen, DetailModal):
            return

        cmd_input = self.query_one("#cmd-input", Input)
        if self._input_is_focused():
            return

        if event.key == "slash" or event.character == "/":
            event.prevent_default()
            event.stop()
            cmd_input.focus()
            cmd_input.value = "/"
            cmd_input.cursor_position = 1
            self._update_autocomplete("/")
        elif event.character == "o":
            event.prevent_default()
            if self.engine.circuit_state in ("OPEN", "PAUSED") or self.engine.circuit_manual_resume:
                self.engine.emit("ℹ", "CIRCUIT BREAKER", "Manual override via 'o' -> resetting tripped breaker to CLOSED.", "cyan")
                self._flush_event_log()
                self._dispatch_command("/probe once --reset-breaker")
            else:
                self._dispatch_command("/probe once")
        elif event.character == "p":
            event.prevent_default()
            if self._bg_thread and self._bg_thread.is_alive():
                self._dispatch_command("/probe stop")
            else:
                self._dispatch_command("/probe start 10")
        elif event.character == "u":
            event.prevent_default()
            if self.engine.upgrade_requests:
                req_id = self.engine.upgrade_requests[0]["request_id"]
                self._dispatch_command(f"/upgrades eval {req_id}")
            else:
                self.engine.emit("ℹ", "IGM", "No pending UPGRADE_REQUEST-* files in candidates/.", "dim")
                self._flush_event_log()
        elif event.character == "a":
            event.prevent_default()
            self._toggle_ai_panel()
        elif event.character == "r" and self._ai_visible:
            event.prevent_default()
            self._toggle_ai_panel(force_open=True, force_refresh=True)
        elif event.character == "c":
            event.prevent_default()
            self._copy_selected_item()
        elif event.character in ("C", "y"):
            event.prevent_default()
            self._copy_diagnostics_bundle()
        elif event.character == "e":
            event.prevent_default()
            self._open_errors_modal()
        elif event.character == "q":
            event.prevent_default()
            self.exit(0)

    def _copy_selected_item(self) -> None:
        """Copy AI interpretation (when AI panel focused), selected incident, error, or log line."""
        if self._ai_visible and self._ai_is_focused() and (self._ai_text or self._ai_error):
            payload = self._ai_text or str(self._ai_error)
            label = f"AI interpretation ({self._ai_agent_label})"
        elif self._selected_incident and self._selected_incident.get("incident_id"):
            payload = self.engine.format_incident_for_clipboard(self._selected_incident)
            label = f"incident {self._selected_incident['incident_id']}"
        elif self.engine.error_details:
            latest = list(self.engine.error_details.values())[-1]
            payload = f"[{latest['id']} {latest['timestamp']} {latest['tag']}]\n{latest['detail']}"
            label = latest["id"]
        elif self.engine.events:
            ev = self.engine.events[-1]
            payload = f"[{ev.timestamp}] {ev.icon} [{ev.tag}] {ev.message}"
            label = "latest log line"
        else:
            self.notify("Nothing to copy yet.", severity="warning", timeout=2.0)
            return

        ok, via = copy_text_to_clipboard(self, payload)
        if ok:
            self.notify(f"Copied {label} to clipboard ({via})", severity="information", timeout=2.5)
        else:
            self.notify(f"Clipboard unavailable ({via}) — use Shift+drag", severity="warning", timeout=3.0)

    def _copy_diagnostics_bundle(self) -> None:
        """Copy active error tracebacks + last 25 event log lines for chat/diagnostics."""
        payload = self.engine.format_diagnostics_bundle(last_n_events=25)
        ok, via = copy_text_to_clipboard(self, payload)
        if ok:
            self.notify(
                f"Copied diagnostics ({min(25, len(self.engine.events))} logs, {len(self.engine.error_details)} error(s)) via {via}",
                severity="information",
                timeout=2.5,
            )
        else:
            self.notify(f"Clipboard unavailable ({via}) — use Shift+drag", severity="warning", timeout=3.0)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "cmd-input":
            return
        raw = event.value.strip()
        event.input.value = ""
        self.query_one("#autocomplete-popup", Static).remove_class("visible")
        self.query_one("#incident-list", ListView).focus()
        if raw:
            self._dispatch_command(raw)

    def _dispatch_command(self, raw: str) -> None:
        low = raw.strip().lower()
        if low in ("/quit", "/exit", "quit", "exit"):
            self.exit(0)
            return
        if low == "/errors":
            self._open_errors_modal()
            return
        if low == "/ai" or low.startswith("/ai "):
            parts = low.split()
            arg = parts[1] if len(parts) > 1 else ""
            if arg == "close":
                if self._ai_visible:
                    self._toggle_ai_panel()
            elif arg == "refresh":
                self._toggle_ai_panel(force_open=True, force_refresh=True)
            elif arg in SUPPORTED_AGENTS or arg == "auto":
                self._toggle_ai_panel(force_open=True, force_refresh=True, agent_override=arg)
            else:
                self._toggle_ai_panel()
            return
        self._run_slash_worker(raw)

    @work(thread=True)
    def _run_slash_worker(self, raw: str) -> None:
        if not self._op_lock.acquire(blocking=False):
            self.engine.push_log("ℹ", "BUSY", f"Operation already in flight; ignored `{raw}`.", "amber")
            return
        try:
            self.engine.push_log("▶", "CMD", raw, "cyan")
            samples_before = len(self.engine.latency_samples)
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    res: CommandResult = execute_slash_command(raw, self.ctx)
            except Exception:
                tb = traceback.format_exc()
                self.engine.push_log("✖", "EXCEPTION", tb.splitlines()[-1], "red", full_error=tb)
                res = CommandResult(False, f"Exception executing {raw}: {tb.splitlines()[-1]}")

            for extra_line in buf.getvalue().splitlines()[:6]:
                if extra_line.strip():
                    self.engine.push_log("ℹ", "OUT", extra_line.strip(), "dim")

            # Only fall back to ctx.latencies if a custom executor didn't emit on_telemetry AND latency > 0
            if raw.strip().lower().startswith("/probe once") and self.ctx.latencies:
                last_ms = int(self.ctx.latencies[-1])
                if last_ms > 0 and len(self.engine.latency_samples) == samples_before:
                    self.engine.push_telemetry({
                        "kind": "health",
                        "item_id": "probe",
                        "latency_ms": last_ms,
                        "status_code": 200 if res.ok else 0,
                        "url": self.engine.target_display,
                    })

            self.ctx.phase = "idle"
            self.ctx.active_arsenal_id = None
            self.ctx.active_step_label = ""
            self.engine.igm.running = False
            self.engine.refresh_from_disk()
            self.call_from_thread(self._apply_command_result, res)
        finally:
            self._op_lock.release()

    def _apply_command_result(self, res: CommandResult) -> None:
        self.engine.drain_queue()
        if res.summary:
            if res.ok:
                self.engine.emit("✔", "RESULT", res.summary, "green")
            else:
                self.engine.record_error("RESULT", res.summary, res.summary)
        self._render_all()
        self._flush_event_log()
        if res.should_quit:
            self.exit(0)
            return
        if res.modal_title and res.modal_lines:
            self.push_screen(DetailModal(res.modal_title, res.modal_lines))


def run_textual_tui(ctx: TuiContext | None = None) -> int:
    """Launch the live Textual high-density TUI. Falls back to REPL when non-TTY."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        from ..repl.session import run_session

        return run_session()
    app = FrugalTextualApp(ctx=ctx)
    rc = app.run()
    return int(rc) if isinstance(rc, int) else 0
