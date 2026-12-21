"""FRUGAL V1.4 — Rich, Real-Time, High-Density Textual TUI.

Implements the 4-pane cyber operations console:
  - Header Bar: Target, IEM seal, Circuit Breaker, Cycle, RPS meter, blinking Health & Clock
  - Pane 1: Probe Telemetry & Live Swarm Heartbeat (dual-wave Braille oscilloscope + avatar + 5-tool matrix)
  - Pane 2 (55%): Deduplicated Incident Ledger & Vulnerabilities (severity badges + scrollable list + detail modal)
  - Pane 3 (45%): Arsenal & Self-Improvement Pipeline (IGM 4-gate tree + status banner)
  - Pane 4: Live Event Stream & Autonomous Action Log (colorized scrollable RichLog)
  - Bottom Command Bar: `/` slash commands with Tab autocomplete + `o`/`p`/`u`/`d`/`q` hotkeys
"""
from __future__ import annotations

import json
import sys
import threading
import time
from typing import Any, Sequence

from rich.text import Text
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Input, ListItem, ListView, RichLog, Static

from orchestrator import probe_loop

from .braille import BRAILLE_BASE, BrailleCanvas
from .commands import CommandResult, TuiContext, execute_slash_command, record_outcome_metrics
from .textual_state import AVATAR_FRAMES, LogEvent, TelemetryEngine
from .widgets import SLASH_SPEC, fit_text, match_slash_autocomplete

EXTRA_SLASH_SPEC: tuple[tuple[str, str], ...] = SLASH_SPEC + (
    ("/demo", "on | off | toggle live swarm simulation"),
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
    """Autocomplete slash commands including `/demo`."""
    stripped = prefix.lstrip()
    if not stripped.startswith("/"):
        return []
    parts = stripped.split()
    if len(parts) <= 1 and not stripped.endswith(" "):
        q = parts[0].lower() if parts else "/"
        return [(cmd, hint) for cmd, hint in EXTRA_SLASH_SPEC if cmd.startswith(q)]
    if parts[0].lower() == "/demo":
        arg = "" if stripped.endswith(" ") else parts[-1].lower()
        return [(tok, desc) for tok, desc in (("on", "enable live swarm simulation"), ("off", "return to real backend")) if tok.startswith(arg)]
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


def render_dual_oscilloscope(
    primary: Sequence[int | float],
    secondary: Sequence[int | float],
    *,
    cols: int,
    rows: int = 4,
    y_max: float = 3300.0,
) -> list[Text]:
    """Render a dual-color (yellow + cyan) 2x4 Braille oscilloscope with Y-axis labels."""
    cols = max(12, cols)
    rows = max(3, rows)
    c1 = BrailleCanvas(cols, rows)
    c2 = BrailleCanvas(cols, rows)

    def _plot_wave(canvas: BrailleCanvas, series: Sequence[int | float]) -> None:
        if not series:
            return
        window = [max(0.0, float(v)) for v in list(series)[-canvas.px_w :]]
        n = len(window)
        pts: list[tuple[int, int]] = []
        for idx, val in enumerate(window):
            x = int(round((idx / max(1, n - 1)) * (canvas.px_w - 1))) if n > 1 else canvas.px_w - 1
            ratio = max(0.0, min(1.0, val / y_max)) if y_max > 0 else 0.0
            y = int(round((1.0 - ratio) * (canvas.px_h - 1)))
            pts.append((x, y))
        for i, (x, y) in enumerate(pts):
            canvas.set_pixel(x, y)
            if i > 0:
                px, py = pts[i - 1]
                canvas.draw_line(px, py, x, y)

    _plot_wave(c1, primary)
    _plot_wave(c2, secondary)

    y_labels = [""] * rows
    y_labels[0] = f"{int(y_max):>4}ms"
    y_labels[rows // 2] = f"{int(y_max / 2):>4}ms"
    y_labels[-1] = "   0ms"

    rendered: list[Text] = []
    mid_row = rows // 2
    for r in range(rows):
        line = Text()
        line.append(f"{y_labels[r]:>6} ", style="#64748B")
        line.append("│", style="#1E293B")
        for c in range(cols):
            m1 = c1._grid[r][c]
            m2 = c2._grid[r][c]
            if m1 and m2:
                ch = chr(BRAILLE_BASE | m1 | m2)
                color = "#EF4444" if r == 0 else "#FACC15"
                line.append(ch, style=f"bold {color}")
            elif m1:
                ch = chr(BRAILLE_BASE | m1)
                if r == 0:
                    color = "#EF4444"
                elif r == 1:
                    color = "#FACC15"
                else:
                    color = "#F59E0B"
                line.append(ch, style=color)
            elif m2:
                ch = chr(BRAILLE_BASE | m2)
                line.append(ch, style="#22D3EE")
            else:
                if r == mid_row and c % 3 == 0:
                    line.append("·", style="#1E293B")
                else:
                    line.append(" ", style="#000000")
        rendered.append(line)
    return rendered


def format_log_event(ev: LogEvent) -> Text:
    """Format a single `LogEvent` into a richly styled Rich `Text` line."""
    color = STYLE_TO_HEX.get(ev.style, "#E2E8F0")
    line = Text()
    line.append(f"[{ev.timestamp}] ", style="#64748B")
    line.append(f"{ev.icon} ", style=f"bold {color}")
    line.append(f"[{ev.tag}] ", style=f"bold {color}")
    line.append(ev.message, style="#E2E8F0" if ev.style not in ("red", "dim") else color)
    return line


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
    """Selectable incident ledger row."""

    def __init__(self, incident: dict[str, Any], rendered: Text) -> None:
        super().__init__(Static(rendered))
        self.incident = incident


class DetailModal(ModalScreen[None]):
    """Scrollable inspection modal for incidents, verdicts, arsenal items, and help."""

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("enter", "close", "Close"),
        Binding("q", "close", "Close"),
    ]

    def __init__(self, title: str, lines: Sequence[str]) -> None:
        super().__init__()
        self._modal_title = title
        self._lines = list(lines)

    def compose(self) -> ComposeResult:
        box = Vertical(id="modal-box")
        box.border_title = f"[ {self._modal_title} ]"
        box.border_subtitle = "↑↓/PgUp/PgDn: scroll · Esc/Enter/q: close"
        with box:
            with VerticalScroll(id="modal-scroll"):
                yield Static("\n".join(self._lines), id="modal-content", markup=False)

    def action_close(self) -> None:
        self.dismiss(None)


class FrugalTextualApp(App[int]):
    """High-density real-time cyber operations TUI for FRUGAL V1.4."""

    CSS_PATH = "textual_app.tcss"
    TITLE = "FRUGAL V1.4"
    ENABLE_COMMAND_PALETTE = False

    def __init__(self, ctx: TuiContext | None = None, *, demo: bool = False) -> None:
        super().__init__()
        self.ctx = ctx or TuiContext()
        self.engine = TelemetryEngine(self.ctx, demo=demo)
        self._op_lock = threading.Lock()
        self._bg_stop = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self._last_incident_sig: list[tuple[str, str, str, int]] = []
        self._disk_refresh_ticks = 0

        # Wire context hooks so live backend operations stream directly into Pane 4
        self.ctx.on_event = self._on_backend_event
        self.ctx.on_step = self._on_backend_step
        self.ctx.start_bg_prober = self._start_bg_prober
        self.ctx.stop_bg_prober = self._stop_bg_prober

    def compose(self) -> ComposeResult:
        with Horizontal(id="header-bar"):
            yield Static("", id="hdr-left")
            yield Static("", id="hdr-center-left")
            yield Static("", id="hdr-center-right")
            yield Static("", id="hdr-right")

        pane1 = Vertical(id="pane-telemetry", classes="panel")
        pane1.border_title = "[ ⚡ PROBE TELEMETRY & LIVE SWARM HEARTBEAT ]"
        pane1.border_subtitle = "o:once · p:auto · d:demo"
        with pane1:
            with Horizontal(id="telemetry-top"):
                yield Static("", id="oscilloscope-box")
                yield Static("", id="avatar-box")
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
                yield Static("", id="arsenal-body")

        pane4 = Vertical(id="pane-events", classes="panel")
        pane4.border_title = "[ 📡 LIVE EVENT STREAM & AUTONOMOUS ACTION LOG ]"
        pane4.border_subtitle = "real-time stream"
        with pane4:
            yield RichLog(id="event-log", highlight=False, markup=False, auto_scroll=True, wrap=True)

        popup = Static("", id="autocomplete-popup")
        popup.border_title = "[ Tab: complete ]"
        yield popup

        with Horizontal(id="command-bar"):
            yield Static("frugal > ", id="cmd-prefix")
            yield CommandInput(
                placeholder="(press '/' for slash commands • 'o' once • 'p' auto • 'u' eval upgrade • 'd' demo • 'q' quit)",
                id="cmd-input",
                select_on_focus=False,
            )

    def on_mount(self) -> None:
        self._render_all()
        self._flush_event_log()
        # Focus incident list initially so single-key hotkeys (o, p, u, d, /, q) work immediately
        self.query_one("#incident-list", ListView).focus()
        self.set_interval(0.25, self._on_tick)

    def on_unmount(self) -> None:
        self._bg_stop.set()

    # --- Backend hooks (may be called from worker threads) ---

    def _on_backend_event(self, message: str) -> None:
        style = "cyan"
        icon = "▶"
        tag = "SWARM"
        low = message.lower()
        if "crit" in low or "fail" in low or "block" in low or "error" in low:
            style, icon, tag = "red", "✖", "ALERT"
        elif "finding" in low or "incident" in low or "inc-" in low:
            style, icon, tag = "amber", "★", "FINDING"
        elif "igm" in low or "upgrade" in low:
            style, icon, tag = "yellow", "⚡", "IGM-GEN"
        elif "iem" in low or "gate" in low or "harness" in low:
            style, icon, tag = "yellow", "⚙", "HARNESS"
        elif "deploy" in low or "pass" in low or "approv" in low:
            style, icon, tag = "green", "✔", "DEPLOY"
        self.engine.emit(icon, tag, message, style)
        try:
            self.call_from_thread(self._flush_event_log)
        except RuntimeError:
            pass

    def _on_backend_step(self, arsenal_id: str, label: str) -> None:
        self.ctx.active_arsenal_id = arsenal_id
        self.ctx.active_step_label = label
        self.ctx.phase = "probing"
        self.ctx.phase_subtitle = f"{arsenal_id}: {label}"

    # --- Background continuous prober ---

    def _start_bg_prober(self, interval: int, target: str | None) -> str:
        if self._bg_thread and self._bg_thread.is_alive():
            return "Continuous prober already running."
        self._bg_stop.clear()
        self.engine.running = True
        self.ctx.phase = "probing"
        self.ctx.phase_subtitle = f"continuous ({interval}s)"

        def _loop() -> None:
            while not self._bg_stop.is_set():
                if self._op_lock.acquire(blocking=False):
                    try:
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
                        )
                        record_outcome_metrics(self.ctx, outcome)
                        self.engine.record_live_probe(outcome)
                        res = outcome.get("result") or {}
                        if res.get("blocked"):
                            self.engine.emit("✖", "SCOPE", str(res.get("error")), "red")
                        else:
                            st = outcome.get("state") or {}
                            self.engine.emit(
                                "✔",
                                "SWARM",
                                f"Pass #{st.get('pass_count', '?')} ({res.get('item_id')}) complete · CB={'OPEN' if st.get('circuit_open') else 'CLOSED'}",
                                "green",
                            )
                        try:
                            self.call_from_thread(self._render_all)
                            self.call_from_thread(self._flush_event_log)
                        except RuntimeError:
                            break
                    finally:
                        self._op_lock.release()
                self._bg_stop.wait(max(2, interval))
            self.engine.running = self.engine.demo
            self.ctx.phase = "idle"
            self.ctx.active_arsenal_id = None
            self.ctx.active_step_label = ""

        self._bg_thread = threading.Thread(target=_loop, daemon=True, name="frugal-bg-prober")
        self._bg_thread.start()
        self.engine.emit("▶", "SWARM", f"Continuous probing started (interval={interval}s).", "cyan")
        return f"Continuous probing started (every {interval}s)."

    def _stop_bg_prober(self) -> str:
        if not (self._bg_thread and self._bg_thread.is_alive()):
            self.engine.running = self.engine.demo
            return "Continuous prober was not running."
        self._bg_stop.set()
        self.engine.running = self.engine.demo
        self.ctx.phase = "idle"
        self.engine.emit("ℹ", "SWARM", "Continuous probing stopped.", "amber")
        return "Continuous probing stopped."

    # --- 250ms Reactive Tick ---

    def _on_tick(self) -> None:
        self.engine.step_tick()
        self._disk_refresh_ticks += 1
        if self._disk_refresh_ticks >= 12 and not self.engine.demo:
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

    def _render_header(self) -> None:
        e = self.engine
        left = Text()
        left.append(f"{e.version} • ", style="bold #22D3EE")
        left.append(f"Target: {e.target_display} ", style="#22D3EE")
        left.append(f"({e.sandbox_label})", style="#64748B")
        self.query_one("#hdr-left", Static).update(left)

        cl = Text()
        iem_style = "bold #22C55E" if e.iem_ok else "bold #EF4444"
        iem_lbl = f"SEALED ({e.iem_count}/{e.iem_count})" if e.iem_ok else "UNSEALED"
        cb_style = "bold #EF4444" if e.circuit_open else "bold #22C55E"
        cb_lbl = "OPEN (TRIPPED)" if e.circuit_open else "CLOSED (NOMINAL)"
        cl.append("IEM: ", style="#94A3B8")
        cl.append(iem_lbl, style=iem_style)
        cl.append(" • CB: ", style="#64748B")
        cl.append(cb_lbl, style=cb_style)
        cl.append(f" • CYCLE #{e.cycle_no}", style="bold #F59E0B")
        self.query_one("#hdr-center-left", Static).update(cl)

        cr = Text()
        ratio = (e.current_rps / e.rps_cap) if e.rps_cap > 0 else 0.0
        bars = max(0, min(8, round(ratio * 8)))
        bar_str = ("|" * bars) + ("." * (8 - bars))
        rate_style = "#EF4444" if ratio >= 0.9 else ("#F59E0B" if ratio >= 0.7 else "#22C55E")
        cr.append("RATE: ", style="#94A3B8")
        cr.append(f"{e.current_rps:.1f}/{e.rps_cap:.1f} RPS ", style=f"bold {rate_style}")
        cr.append(f"[{bar_str}]", style=rate_style)
        self.query_one("#hdr-center-right", Static).update(cr)

        right = Text()
        blink_on = (e.tick // 2) % 2 == 0
        if e.circuit_open:
            dot, state_lbl, st_style = ("●" if blink_on else "○"), "TRIPPED", "bold #EF4444"
        elif e.running or self.ctx.phase != "idle":
            dot, state_lbl, st_style = ("●" if blink_on else "○"), "RUNNING", "bold #22C55E"
        else:
            dot, state_lbl, st_style = "●", "STANDBY", "bold #22D3EE"
        right.append(f"HEALTH: {e.health_pct}% ", style="bold #22C55E" if e.health_pct >= 80 else "bold #EF4444")
        right.append(f"{dot} {state_lbl}", style=st_style)
        right.append(f" • {time.strftime('%H:%M:%S')}", style="#94A3B8")
        self.query_one("#hdr-right", Static).update(right)

    def _render_telemetry_pane(self) -> None:
        e = self.engine
        osc_widget = self.query_one("#oscilloscope-box", Static)
        avail_w = max(28, (osc_widget.size.width or 72) - 9)
        wave_lines = render_dual_oscilloscope(e.latencies, e.secondary_wave, cols=avail_w, rows=4, y_max=3300.0)

        active_swarms, total_swarms = e.active_swarm_count()
        sub = Text()
        sub.append("  AVG: ", style="#64748B")
        sub.append(f"{e.avg_latency_ms()}ms", style="bold #FACC15")
        sub.append(" | ", style="#334155")
        sub.append(f"{e.probes_per_min} probes/min", style="bold #22D3EE")
        sub.append(" | ", style="#334155")
        sub.append(f"SWARMS ACTIVE: {active_swarms}/{total_swarms}", style="bold #22C55E")
        if e.demo:
            sub.append("  [DEMO SIM]", style="bold #F59E0B")

        osc_text = Text()
        for wl in wave_lines:
            osc_text.append_text(wl)
            osc_text.append("\n")
        osc_text.append_text(sub)
        osc_widget.update(osc_text)

        # Avatar & heartbeat counters
        av_widget = self.query_one("#avatar-box", Static)
        face = AVATAR_FRAMES[(e.tick // 3) % len(AVATAR_FRAMES)] if (e.running or self.ctx.phase != "idle") else "(-_•)"
        pulse = (e.tick // 2) % 2 == 0
        tag_lbl = "[ SWARM ACTIVE ]" if (e.running or self.ctx.phase != "idle") else "[ SWARM STANDBY ]"
        tag_style = ("bold #000000 on #22C55E" if pulse else "bold #22C55E") if (e.running or self.ctx.phase != "idle") else "bold #22D3EE"
        subtitle = (
            f"Orchestrating {len(e.swarm_tools)} concurrent cyber tools"
            if e.demo
            else (self.ctx.phase_subtitle or f"Standing by · {len(e.arsenal_items)} arsenal items")
        )
        av = Text()
        av.append(f"  {face}  ", style="bold #22D3EE")
        av.append(tag_lbl, style=tag_style)
        av.append("\n")
        av.append(f"  {fit_text(subtitle, max(24, (av_widget.size.width or 38) - 4), pad=False)}\n", style="#94A3B8")
        av.append("  ────────────────────────────────\n", style="#1E293B")
        av.append("  SWEEPS: ", style="#64748B")
        av.append(f"#{e.sweeps}", style="bold #FACC15")
        av.append(" | PROBES: ", style="#64748B")
        av.append(f"{e.probes_total}", style="bold #22D3EE")
        av.append(" | PASS: ", style="#64748B")
        av.append(f"{e.probes_pass}\n", style="bold #22C55E")
        av.append("  ERR: ", style="#64748B")
        av.append(f"{e.probes_err}", style="bold #EF4444" if e.probes_err else "#64748B")
        av.append(" | INCIDENTS: ", style="#64748B")
        av.append(f"{len(e.incidents)}", style="bold #F59E0B")
        av.append(" | MODE: ", style="#64748B")
        av.append("DEMO" if e.demo else "LIVE", style="bold #F59E0B" if e.demo else "bold #22C55E")
        av_widget.update(av)

        # Swarm Tool Status Matrix (5 rows)
        mat_widget = self.query_one("#swarm-matrix", Static)
        mat = Text()
        for idx, tool in enumerate(e.swarm_tools[:5]):
            icon = tool.icon()
            if tool.status == "complete":
                icon_style, bar_style = "bold #22C55E", "#22C55E"
            elif tool.status == "active":
                icon_style, bar_style = "bold #22D3EE", "#22D3EE"
            elif tool.status == "running":
                icon_style, bar_style = "bold #F59E0B", "#F59E0B"
            else:
                icon_style, bar_style = "#475569", "#334155"

            mat.append(f"[{icon}] ", style=icon_style)
            mat.append(f"{fit_text(tool.tool_id, 22)} ", style="bold #E2E8F0" if tool.status != "pending" else "#64748B")
            bar = tool.progress_bar(16)
            filled_n = bar.count("|")
            mat.append("[", style="#334155")
            if filled_n:
                mat.append("|" * filled_n, style=bar_style)
            if filled_n < len(bar):
                mat.append("." * (len(bar) - filled_n), style="#334155")
            mat.append("] ", style="#334155")

            if tool.status == "pending":
                mat.append("PENDING NEXT CYCLE", style="#64748B")
            else:
                mat.append(f"{tool.progress:>3}% ", style="bold #F8FAFC")
                mat.append(f"- {tool.detail}", style="#94A3B8" if tool.status != "complete" else "#22C55E")
            if idx < min(len(e.swarm_tools), 5) - 1:
                mat.append("\n")
        mat_widget.update(mat)

    def _render_incidents_pane(self) -> None:
        e = self.engine
        c = e.severity_counts()
        badges = Text()
        badges.append(f"[CRIT: {c['critical']}]", style="bold #EF4444 on #000000")
        badges.append("  ")
        badges.append(f"[HIGH: {c['high']}]", style="bold #F97316")
        badges.append("  ")
        badges.append(f"[MED: {c['medium']}]", style="bold #F59E0B")
        badges.append("  ")
        badges.append(f"[LOW: {c['low']}]", style="bold #22D3EE")
        badges.append("  ")
        badges.append(f"[OPEN: {c['open']}]", style="#94A3B8")
        badges.append("  ")
        badges.append(f"[MITIGATED: {c['mitigated']}]", style="bold #15803D")
        self.query_one("#incident-badges", Static).update(badges)

        # Rebuild ListView only when incident rows actually change (preserves selection & scroll)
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
                empty_txt = Text("  No deduplicated incidents yet — press `o` to probe or `d` for demo mode.", style="#64748B")
                lv.append(IncidentItem({"info": "No incidents recorded yet."}, empty_txt))
            else:
                for inc in e.incidents:
                    sev = str(inc.get("severity", "info")).lower()
                    sev_short = SEVERITY_SHORT.get(sev, sev[:4].upper())
                    sev_style = SEVERITY_COLORS.get(sev, "#94A3B8")
                    iid = str(inc.get("incident_id", "INC-?"))
                    title = str(inc.get("title", ""))
                    badge_state = str(inc.get("badge_state") or inc.get("status", "OPEN")).upper()
                    row = Text()
                    row.append(f"[{sev_short}] ", style=sev_style)
                    row.append(f"{iid} ", style="bold #CBD5E1")
                    row.append("• ", style="#475569")
                    row.append(f"{title} ", style="#E2E8F0")
                    st_color = (
                        "#EF4444"
                        if "EXPLOIT" in badge_state or sev == "critical"
                        else ("#15803D" if "MITIGAT" in badge_state else "#F59E0B")
                    )
                    row.append(f"[{badge_state}]", style=f"bold {st_color}")
                    lv.append(IncidentItem(inc, row))
            if lv.children:
                lv.index = min(prev_idx, len(lv.children) - 1)
            self._last_incident_sig = sig

        # Pulsing action footer
        pulse_color = "#22D3EE" if (e.tick // 2) % 2 == 0 else "#F59E0B"
        foot = Text(e.footer_note, style=f"bold {pulse_color}")
        self.query_one("#incident-footer", Static).update(foot)

    def _render_arsenal_pane(self) -> None:
        e = self.engine
        body = Text()

        # Active Pipeline Header
        stage_labels = ["1:AST", "2:Scope", "3:Sandbox", "4:Scenario Harness"]
        for idx, lbl in enumerate(stage_labels):
            gate = e.igm.gates[idx] if idx < len(e.igm.gates) else None
            st = gate.status if gate else "pending"
            if st == "passed":
                color = "bold #22C55E"
            elif st == "evaluating":
                color = "bold #FACC15"
            elif st == "failed":
                color = "bold #EF4444"
            else:
                color = "#64748B"
            body.append(f"[{lbl}]", style=color)
            if idx < len(stage_labels) - 1:
                body.append(" ", style="#334155")
        body.append("\n")

        # Arsenal Tool Status indicators
        if e.demo:
            arsenal_rows = [
                ("repo-secret-and-sast-sweep (def)", "ACTIVE", "#22C55E"),
                ("web-auth-surface-low-and-slow", "EXECUTING (v1.2 upgraded)", "#FACC15"),
                ("http_endpoint_enum", "SCANNING", "#22D3EE"),
                ("ssrf-probe-chain-v2", "LOADED", "#94A3B8"),
            ]
        else:
            arsenal_rows = []
            for item in e.arsenal_items[:4]:
                aid = item["id"]
                src = "live" if item.get("source") == "live" else "def"
                if self.ctx.active_arsenal_id == aid:
                    arsenal_rows.append((f"{aid} ({src})", "EXECUTING", "#FACC15"))
                elif src == "live":
                    arsenal_rows.append((f"{aid} ({src})", "ACTIVE (upgraded)", "#22C55E"))
                else:
                    arsenal_rows.append((f"{aid} ({src})", "LOADED", "#22D3EE"))
            if not arsenal_rows:
                arsenal_rows.append(("arsenal/default", "EMPTY", "#64748B"))

        for name, st_lbl, st_hex in arsenal_rows:
            body.append("[ARS] ", style="bold #22D3EE")
            body.append(f"{name} ", style="#CBD5E1")
            body.append("-> ", style="#475569")
            body.append(f"{st_lbl}\n", style=f"bold {st_hex}")

        # Self-Improvement Loop (IGM) section
        body.append("--- [ SELF-IMPROVEMENT LOOP (IGM) ] ---\n", style="bold #F59E0B")
        req_lbl = e.igm.request_id or "NONE (IDLE)"
        body.append("[UPG] ", style="bold #FACC15")
        body.append(f"GENERATING: {req_lbl}\n", style="bold #FACC15" if e.igm.request_id else "#64748B")

        for idx, g in enumerate(e.igm.gates):
            branch = "└─" if idx == len(e.igm.gates) - 1 else "├─"
            body.append(f"{branch} Gate {g.gate_no}: {g.name} ", style="#CBD5E1")
            if g.status == "passed":
                body.append("[✔ PASSED] ", style="bold #22C55E")
            elif g.status == "evaluating":
                body.append("[▶ EVALUATING...] ", style="bold #FACC15")
            elif g.status == "failed":
                body.append("[✖ FAILED] ", style="bold #EF4444")
            else:
                body.append("[· PENDING] ", style="#64748B")
            body.append(f"{g.detail}\n", style="#94A3B8")

        pulse_on = (e.tick // 2) % 2 == 0
        if "PASSED" in e.igm.banner or "READY" in e.igm.banner:
            b_style = "bold #000000 on #22C55E" if pulse_on else "bold #22C55E"
        elif e.igm.active or "PROGRESS" in e.igm.banner or "SYNTHESIZ" in e.igm.banner:
            b_style = "bold #000000 on #F59E0B" if pulse_on else "bold #FACC15"
        else:
            b_style = "#64748B"
        body.append(f" {e.igm.banner} ", style=b_style)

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

    def on_key(self, event: events.Key) -> None:
        # Ignore global hotkeys while a modal is open
        if isinstance(self.screen, DetailModal):
            return

        cmd_input = self.query_one("#cmd-input", Input)
        if self._input_is_focused():
            return

        # Global hotkeys when command input is not focused
        if event.key == "slash" or event.character == "/":
            event.prevent_default()
            event.stop()
            cmd_input.focus()
            cmd_input.value = "/"
            cmd_input.cursor_position = 1
            self._update_autocomplete("/")
        elif event.character == "o":
            event.prevent_default()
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
                self._dispatch_command(f"/upgrades eval {req_id} --deterministic")
            elif self.engine.demo:
                self.engine._advance_demo_igm()
                self._render_all()
                self._flush_event_log()
            else:
                self.engine.emit("ℹ", "IGM", "No pending UPGRADE_REQUEST-* files. Run a probe or press `d` for demo.", "amber")
                self._flush_event_log()
        elif event.character == "d":
            event.prevent_default()
            on = self.engine.toggle_demo()
            self.engine.emit("⚡", "MODE", f"Demo telemetry simulation {'ENABLED' if on else 'DISABLED'}.", "amber" if on else "cyan")
            self._render_all()
            self._flush_event_log()
        elif event.character == "q":
            event.prevent_default()
            self.exit(0)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        item = event.item
        if isinstance(item, IncidentItem):
            iid = str(item.incident.get("incident_id", "Incident"))
            self.push_screen(DetailModal(f"Incident {iid}", json.dumps(item.incident, indent=2).splitlines()))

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
        if low.startswith("/demo"):
            parts = low.split()
            val: bool | None = None
            if len(parts) > 1 and parts[1] in ("on", "true", "1"):
                val = True
            elif len(parts) > 1 and parts[1] in ("off", "false", "0"):
                val = False
            on = self.engine.toggle_demo(val)
            self.engine.emit("⚡", "MODE", f"Demo telemetry simulation {'ENABLED' if on else 'DISABLED'}.", "amber" if on else "cyan")
            self._render_all()
            self._flush_event_log()
            return
        self._run_slash_worker(raw)

    @work(thread=True)
    def _run_slash_worker(self, raw: str) -> None:
        if not self._op_lock.acquire(blocking=False):
            self.engine.emit("ℹ", "BUSY", f"Operation already in flight; ignored `{raw}`.", "amber")
            self.call_from_thread(self._flush_event_log)
            return
        try:
            self.engine.emit("▶", "CMD", raw, "cyan")
            self.call_from_thread(self._flush_event_log)
            res: CommandResult = execute_slash_command(raw, self.ctx)
            self.ctx.phase = "idle"
            self.ctx.active_arsenal_id = None
            self.ctx.active_step_label = ""
            self.engine.refresh_from_disk()
            self.call_from_thread(self._apply_command_result, res)
        finally:
            self._op_lock.release()

    def _apply_command_result(self, res: CommandResult) -> None:
        if res.summary:
            self.engine.emit("✔" if res.ok else "✖", "RESULT", res.summary, "green" if res.ok else "red")
        self._render_all()
        self._flush_event_log()
        if res.should_quit:
            self.exit(0)
            return
        if res.modal_title and res.modal_lines:
            self.push_screen(DetailModal(res.modal_title, res.modal_lines))


def run_textual_tui(ctx: TuiContext | None = None, *, demo: bool = False) -> int:
    """Launch the Textual high-density TUI. Falls back to REPL when non-TTY."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        from ..repl.session import run_session

        return run_session()
    app = FrugalTextualApp(ctx=ctx, demo=demo)
    rc = app.run()
    return int(rc) if isinstance(rc, int) else 0
