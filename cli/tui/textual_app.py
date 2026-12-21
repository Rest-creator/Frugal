"""FRUGAL — Clean, Findings-First Interactive Textual TUI.

100% live backend state — zero mock/demo data:
  - Compact 1-line Header: Target URL, HEALTH, CB state, active mode & clock
  - Primary Left Pane (62%): Verified Findings (CONFIRMED & deduplicated by default,
    suppressed soft-404 false positives tucked behind 'f', Enter -> detail modal
    with redacted evidence, remediation, [v] Verify now, [c] Copy)
  - Secondary Right Pane (38%): Claude-style animated status widget, session-only
    active/completed checks (no idle boilerplate), live `security_report.md` path
    and last-updated timestamp (IGM hidden until explicit `/igm`)
  - Opt-in AI Interpreter Panel: hidden until 'a' or '/ai'
  - Compact Bottom Activity Log (4 lines): high-signal events only
  - Bottom Command Bar (`frugal >`): 's' scan, 'v' verify, 'f' false-pos, 'r' report,
    'p' auto, 'a' AI, 'c' copy, 'q' quit, and '/' slash commands with Tab completion
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Callable, Sequence

from rich.text import Text
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, ListItem, ListView, RichLog, Static

import config
import scope
from ai import SUPPORTED_AGENTS, SYSTEM_PROMPT, AgentResult, build_live_snapshot, invoke_local_agent, resolve_agent
from orchestrator import probe_loop, run_cycle as orchestrator_cycle
from prober import verifier
from reporter import incident_ledger, security_report

from .braille import BRAILLE_BASE, BrailleCanvas
from .commands import CommandResult, TuiContext, execute_slash_command, record_outcome_metrics
from .textual_state import (
    CLAUDE_GLYPHS,
    SPINNER_FRAMES,
    LiveTelemetryEngine,
    LogEvent,
)
from .widgets import fit_text

_BARE_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?(?:/.*)?$")

LIVE_SLASH_SPEC: tuple[tuple[str, str], ...] = (
    ("/scan", "[url] run soft-404 verified security scan & update report"),
    ("/verify", "<INC-id | all> re-verify finding(s) & transition OPEN -> MITIGATED"),
    ("/report", "[path | json | snapshot] view/copy latest security_report.md"),
    ("/target", "<url | show | set | verify> switch or inspect authorized target"),
    ("/auto", "toggle continuous autonomous probing loop"),
    ("/ai", "[refresh | close | claude | agy | codex | gemini] opt-in AI interpreter"),
    ("/igm", "[status | eval <REQ-id>] inspect or run IGM self-improvement pipeline"),
    ("/cb", "reset | status (circuit breaker override & cooldown status)"),
    ("/status", "show scope, health, and incident summary"),
    ("/errors", "open captured runtime & sandbox tracebacks"),
    ("/quit", "exit Frugal cleanly"),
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
    """Autocomplete live slash commands for the findings-first interactive TUI."""
    stripped = prefix.lstrip()
    if not stripped.startswith("/"):
        return []
    parts = stripped.split()
    if len(parts) <= 1 and not stripped.endswith(" "):
        q = parts[0].lower() if parts else "/"
        all_specs = LIVE_SLASH_SPEC + (("/upgrade", "alias for /igm eval"),)
        return [(cmd, hint) for cmd, hint in all_specs if cmd.startswith(q)]

    cmd = parts[0].lower()
    arg = "" if stripped.endswith(" ") else parts[-1].lower()
    if cmd == "/verify":
        opts: list[tuple[str, str]] = [("all", "re-verify every open incident")]
        for eid in extra_ids:
            if eid.startswith("INC-"):
                opts.append((eid, "re-verify this incident"))
        return [(tok, desc) for tok, desc in opts if tok.lower().startswith(arg)]
    if cmd == "/ai":
        opts = [
            ("refresh", "re-run AI interpretation on latest live snapshot"),
            ("close", "hide AI INTERPRETER panel"),
            ("claude", "run interpreter via local claude CLI"),
            ("agy", "run interpreter via local agy CLI"),
            ("codex", "run interpreter via local codex CLI"),
            ("gemini", "run interpreter via local gemini CLI"),
        ]
        return [(tok, desc) for tok, desc in opts if tok.startswith(arg)]
    if cmd in ("/igm", "/upgrade", "/upgrades"):
        opts = [("status", "show pending UPGRADE_REQUEST items & 4-gate state"), ("eval", "evaluate an upgrade request")]
        for eid in extra_ids:
            if eid.startswith("UPGRADE_REQUEST-"):
                opts.append((eid, "pending upgrade request"))
        return [(tok, desc) for tok, desc in opts if tok.lower().startswith(arg)]
    if cmd == "/cb":
        opts = [("reset", "reset tripped breaker to CLOSED"), ("status", "show circuit breaker state & cooldown")]
        return [(tok, desc) for tok, desc in opts if tok.startswith(arg)]
    if cmd == "/report":
        opts = [
            ("show", "generate & preview security_report.md"),
            ("path", "copy & display current report path"),
            ("json", "preview structured JSON report"),
            ("snapshot", "write report + timestamped snapshot"),
        ]
        return [(tok, desc) for tok, desc in opts if tok.startswith(arg)]
    if cmd == "/target":
        opts = [("show", "show active scope policy"), ("set", "set allowlisted target URL/host"), ("verify", "verify target against scope")]
        return [(tok, desc) for tok, desc in opts if tok.startswith(arg)]
    return []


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
    """Render a btop-style 2x4 Braille line graph with Bresenham interpolation."""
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

    thresh_y = _to_y(threshold_ms)
    thresh_canvas.draw_dashed_hline(thresh_y, step=3)

    col_peak = [0.0] * cols
    if clean:
        window = clean[-curve_canvas.px_w :]
        n = len(window)
        pts: list[tuple[int, int, float]] = []
        for idx, val in enumerate(window):
            x = int(round((idx / max(1, n - 1)) * (curve_canvas.px_w - 1))) if n > 1 else curve_canvas.px_w - 1
            y = _to_y(val)
            pts.append((x, y, val))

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
                for fy in range(top_y + 2, fill_canvas.px_h):
                    if (sx + fy) % 2 == 0:
                        fill_canvas.set_pixel(sx, fy)
    else:
        curve_canvas.draw_dashed_hline(curve_canvas.px_h - 1, step=4)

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
                line.append(chr(BRAILLE_BASE | tmask), style="#475569")
            elif fmask and clean:
                ch = chr(BRAILLE_BASE | fmask)
                style = "#7F1D1D" if cval > threshold_ms else ("#78350F" if cval >= threshold_ms * 0.70 else "#164E63")
                line.append(ch, style=style)
            elif cmask:
                line.append(chr(BRAILLE_BASE | cmask), style="#334155")
            else:
                line.append(" ")
        rendered.append(line)
    return rendered


def format_log_event(ev: LogEvent) -> Text:
    color = STYLE_TO_HEX.get(ev.style, "#E2E8F0")
    line = Text()
    line.append(f"[{ev.timestamp}] ", style="#64748B")
    line.append(f"{ev.icon} ", style=f"bold {color}")
    line.append(f"[{ev.tag}] ", style=f"bold {color}")
    line.append(ev.message, style="#E2E8F0" if ev.style not in ("red", "dim") else color)
    return line


def format_incident_detail_lines(inc: dict[str, Any]) -> list[str]:
    """Build a crisp, human + agent readable detail view for an incident (secrets redacted)."""
    inc_id = str(inc.get("incident_id", "INC-?"))
    vuln_class = str(inc.get("vuln_class", "unknown"))
    sev = str(inc.get("severity", "medium")).upper()
    status = str(inc.get("status", "open")).upper()
    target = str(inc.get("target") or "")
    paths = security_report._incident_paths(inc)
    guidance = security_report._guidance_for_finding(vuln_class, target, paths, inc)
    ev = inc.get("evidence") or {}
    snippet = verifier.redact_secrets(ev.get("snippet", "") if isinstance(ev, dict) else str(ev))

    lines = [
        f"Incident ID : {inc_id}",
        f"Rule        : {vuln_class}   |   Severity: {sev}   |   Status: {status}",
        f"Target      : {target}",
        f"Paths ({len(paths)})   : {', '.join(paths)}",
        f"Seen        : first {inc.get('first_seen', '-')}  ·  last {inc.get('last_seen', '-')}  (occurrences: {inc.get('occurrence_count', len(paths))})",
    ]
    if inc.get("mitigated_at"):
        lines.append(f"Mitigated   : {inc['mitigated_at']}")
    lines.extend([
        "",
        "── Evidence (Secrets Redacted) ───────────────────────────────────────",
        snippet or "(no snippet captured)",
        f"Repro: {guidance['repro_cmd']}",
        "",
        "── Root Cause & Impact ───────────────────────────────────────────────",
        guidance["root_cause"],
        "",
        "── Remediation Steps ─────────────────────────────────────────────────",
        guidance["remediation_spec"],
        "",
        "── Verification ──────────────────────────────────────────────────────",
        f"Press 'v' now or run: frugal verify {inc_id}",
        f"Manual check: {guidance['verify_cmd']}",
    ])
    return lines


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
    """Selectable finding row (either CONFIRMED incident or toggled FALSE_POSITIVE)."""

    def __init__(self, incident: dict[str, Any], rendered: Text, *, is_false_positive: bool = False) -> None:
        super().__init__(Static(rendered))
        self.incident = incident
        self.is_false_positive = is_false_positive


class DetailModal(ModalScreen[None]):
    """Scrollable inspection modal with [v] Verify now, [c] Copy, and [Esc] Close."""

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("enter", "close", "Close"),
        Binding("q", "close", "Close"),
        Binding("c", "copy_details", "Copy"),
        Binding("v", "verify_now", "Verify now"),
    ]

    def __init__(
        self,
        title: str,
        lines: Sequence[str],
        *,
        verify_callback: Callable[[], None] | None = None,
    ) -> None:
        super().__init__()
        self._modal_title = title
        self._lines = list(lines)
        self._verify_callback = verify_callback

    def compose(self) -> ComposeResult:
        box = Vertical(id="modal-box")
        box.border_title = f"[ {self._modal_title} ]"
        sub_parts = ["↑↓:scroll"]
        if self._verify_callback is not None:
            sub_parts.append("[v] Verify now")
        sub_parts.extend(["[c] Copy", "Esc:close"])
        box.border_subtitle = " · ".join(sub_parts)
        with box:
            with VerticalScroll(id="modal-scroll"):
                yield Static("\n".join(self._lines), id="modal-content", markup=False)
            with Horizontal(id="modal-actions"):
                if self._verify_callback is not None:
                    yield Button("[v] Verify now", id="modal-verify-btn")
                yield Button("[c] Copy", id="modal-copy-btn")
                yield Button("[Esc] Close", id="modal-close-btn")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "modal-verify-btn":
            self.action_verify_now()
        elif event.button.id == "modal-copy-btn":
            self.action_copy_details()
        elif event.button.id == "modal-close-btn":
            self.action_close()

    def action_verify_now(self) -> None:
        cb = self._verify_callback
        if cb is None:
            return
        self.dismiss(None)
        cb()

    def action_copy_details(self) -> None:
        payload = f"=== {self._modal_title} ===\n" + "\n".join(self._lines)
        ok, via = copy_text_to_clipboard(self.app, payload)
        if ok:
            self.app.notify(f"Copied to clipboard ({via})", severity="information", timeout=2.5)
        else:
            self.app.notify(f"Clipboard unavailable ({via}) — use Shift+drag", severity="warning", timeout=3.0)

    def action_close(self) -> None:
        self.dismiss(None)


class FrugalTextualApp(App[int]):
    """Clean, findings-first interactive TUI for Frugal (100% live backend state)."""

    CSS_PATH = "textual_app.tcss"
    TITLE = "FRUGAL"
    ENABLE_COMMAND_PALETTE = False

    def __init__(
        self,
        ctx: TuiContext | None = None,
        *,
        ai_invoker: Any = None,
        url_fetcher: Any = None,
    ) -> None:
        super().__init__(ansi_color=True)
        self.ctx = ctx or TuiContext()
        self.engine = LiveTelemetryEngine(self.ctx)
        self._op_lock = threading.Lock()
        self._bg_stop = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self._last_findings_sig: list[tuple[Any, ...]] = []
        self._selected_incident: dict[str, Any] | None = None
        self._selected_is_fp: bool = False
        self._show_false_positives: bool = False
        self._disk_refresh_ticks = 0
        self._url_fetcher = url_fetcher

        # Opt-in AI Interpreter state (hidden & idle until user presses 'a' or '/ai')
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
            yield Static("", id="hdr-right")

        with Horizontal(id="main-row"):
            pane_inc = Vertical(id="pane-incidents", classes="panel")
            pane_inc.border_title = "[ 🛡 VERIFIED FINDINGS ]"
            pane_inc.border_subtitle = "s:scan · v:verify · f:false-pos · Enter:detail"
            with pane_inc:
                yield Static("", id="incident-badges")
                yield ListView(id="incident-list")
                yield Static("", id="incident-footer")

            pane_st = Vertical(id="pane-status", classes="panel")
            pane_st.border_title = "[ ✳ STATUS & REPORT ]"
            pane_st.border_subtitle = "r:report · a:AI · /igm"
            with pane_st:
                yield Static("", id="status-widget")
                with VerticalScroll(id="checks-scroll"):
                    yield Static("", id="checks-body")
                yield Static("", id="report-status")

        pane_ai = Vertical(id="pane-ai", classes="panel")
        pane_ai.border_title = "[ ✳ AI INTERPRETER · via auto ]"
        pane_ai.border_subtitle = "r:refresh · c:copy · a:close"
        with pane_ai:
            with VerticalScroll(id="ai-scroll"):
                yield Static("", id="ai-body")

        pane_ev = Vertical(id="pane-events", classes="panel")
        pane_ev.border_title = "[ 📡 ACTIVITY ]"
        pane_ev.border_subtitle = "e:errors · c:copy · Shift+drag:select"
        with pane_ev:
            yield RichLog(id="event-log", highlight=False, markup=False, auto_scroll=True, wrap=True)

        popup = Static("", id="autocomplete-popup")
        popup.border_title = "[ Tab: complete ]"
        yield popup

        with Horizontal(id="command-bar"):
            yield Static("frugal > ", id="cmd-prefix")
            yield CommandInput(
                placeholder="('/' cmds • 's' scan • 'v' verify • 'f' false-pos • 'r' report • 'p' auto • 'a' AI • 'c' copy • 'q' quit)",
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
        # Lightweight background check without spamming the compact activity stream on success
        from sandbox import runner as sandbox_runner

        ok, detail = sandbox_runner.docker_available()
        if not ok:
            self.engine.push_sandbox_health(False, detail)
            return
        img = sandbox_runner.detect_python_image()
        if not img:
            self.engine.push_sandbox_health(False, f"{detail} (no sandbox python image)")
            return
        self.engine.push_sandbox_health(True, f"{detail} · {img}")

    # --- Thread-safe backend callbacks ---

    def _on_backend_event(self, message: str) -> None:
        low = message.lower()
        if (
            (message.startswith("✖ ") and " error (" in message)
            or (message.startswith("⏱ ") and " timeout (" in message)
            or (message.startswith("📦 ") and "MISSING_IMAGE" in message)
        ):
            return
        if "missing_image" in low:
            self.engine.push_log("📦", "MISSING_IMAGE", message, "amber")
        elif "timeout" in low or "timed out" in low:
            self.engine.push_log("⏱", "TIMEOUT", message, "amber")
        elif any(k in low for k in ("error", "fail", "block", "traceback", "exception")):
            self.engine.push_log("✖", "ERROR", message, "red", full_error=message)
        elif any(k in low for k in ("finding", "incident", "inc-")):
            self.engine.push_log("★", "FINDING", message, "amber")
        elif any(k in low for k in ("done", "pass", "mitigated", "fixed")):
            self.engine.push_log("✔", "CHECK", message, "green")

    def _on_backend_step(self, arsenal_id: str, label: str) -> None:
        self.ctx.active_arsenal_id = arsenal_id
        self.ctx.active_step_label = label
        self.ctx.phase = "probing"
        self.ctx.phase_subtitle = f"{arsenal_id}: {label}"

    # --- Fast Verified Scan (`s` / `/scan [url]`) ---

    def _start_verified_scan(self, target_override: str | None = None) -> None:
        self._run_verified_scan_worker(target_override)

    @work(thread=True)
    def _run_verified_scan_worker(self, target_override: str | None = None) -> None:
        if not self._op_lock.acquire(blocking=False):
            self.engine.push_log("ℹ", "BUSY", "Another check is already running.", "amber")
            return
        try:
            raw_target = (target_override or "").strip()
            if raw_target:
                if not raw_target.startswith(("http://", "https://")) and _BARE_HOST_RE.match(raw_target):
                    raw_target = f"https://{raw_target}"
            else:
                pol = scope.load_scope(self.ctx.scope_path)
                raw_target = probe_loop.resolve_default_target(pol) or ""

            if not raw_target:
                self.engine.push_log("✖", "SCOPE", "No target configured. Run `/target <url>` first.", "red")
                return

            self.engine.scan_running = True
            self.engine.active_target = raw_target
            self.engine.activity_started_at = time.monotonic()
            self.engine.session_checks = [
                {"name": "soft404_baseline", "status": "RUNNING", "detail": f"fingerprinting {raw_target}"},
                {"name": "header_audit", "status": "RUNNING", "detail": "checking security headers & CORS"},
                {"name": "sensitive_paths", "status": "RUNNING", "detail": "/.env, /.git/HEAD, /swagger.json, /admin"},
            ]
            self.engine.push_log("▶", "SCAN", f"Scanning {raw_target} (soft-404 verification enabled)...", "cyan")

            res = verifier.run_verified_url_scan(
                raw_target,
                scope_path=self.ctx.scope_path,
                fetcher=self._url_fetcher,
            )

            if not res.get("ok"):
                err = str(res.get("error") or "scan failed")
                self.engine.session_checks = [{"name": "verified_scan", "status": "ERROR", "detail": err[:70]}]
                self.engine.push_log("✖", "SCAN", err, "red", full_error=err)
                return

            origin = str(res["target"])
            bl = res.get("baseline") or {}
            confirmed = res.get("confirmed") or []
            fps = res.get("false_positives") or []
            routes = res.get("checked_header_routes") or []

            self.engine.last_baseline = bl
            self.engine.false_positives = list(fps)
            for lat in res.get("latencies_ms") or []:
                self.engine.push_telemetry({"kind": "health", "item_id": "frugal-verify", "latency_ms": lat, "status_code": 200, "url": origin})

            self.engine.push_log(
                "ℹ",
                "BASELINE",
                f"Soft-404 baseline: HTTP {bl.get('status_code', '-')} ({bl.get('content_type') or 'unknown'}, {bl.get('body_length', 0)}B)",
                "dim",
            )

            # Upsert deduplicated CONFIRMED findings and reconcile legacy false positives
            incident_ledger.record_incidents(origin, confirmed, ledger_path=self.ctx.ledger_path)
            active_fps: set[str] = set()
            for f in confirmed:
                _iid, fp = incident_ledger.compute_fingerprint(
                    origin,
                    str(f.get("vuln_class") or f.get("rule_id") or "unknown"),
                    severity=str(f.get("severity") or "medium"),
                )
                active_fps.add(fp)
            mitigated = incident_ledger.reconcile_mitigated(origin, None, active_fps, ledger_path=self.ctx.ledger_path)

            eff_report_dir = (
                self.ctx.ledger_path.parent
                if self.ctx.ledger_path != config.INCIDENTS_LEDGER_FILE
                else config.REPORT_DIR
            )
            rep = security_report.generate_domain_security_report(
                origin,
                ledger_path=self.ctx.ledger_path,
                scope_path=self.ctx.scope_path,
                report_dir=eff_report_dir,
                false_positives=fps,
            )
            self.engine.last_report_path = str(rep["path"])
            self.engine.last_report_updated = time.strftime("%Y-%m-%d %H:%M:%S")

            sens_confirmed = sum(
                1 for f in confirmed if f.get("vuln_class") in {"exposed_env", "exposed_git_head", "exposed_swagger", "exposed_admin"}
            )
            hdr_confirmed = len(confirmed) - sens_confirmed
            self.engine.session_checks = [
                {
                    "name": "soft404_baseline",
                    "status": "COMPLETE",
                    "detail": f"HTTP {bl.get('status_code', '-')} ({bl.get('content_type') or '?'}, {bl.get('body_length', 0)}B)",
                },
                {
                    "name": "header_audit",
                    "status": "COMPLETE",
                    "detail": f"{len(routes)} route(s) · {hdr_confirmed} confirmed",
                },
                {
                    "name": "sensitive_paths",
                    "status": "COMPLETE",
                    "detail": f"{sens_confirmed} confirmed · {len(fps)} soft-404 suppressed",
                },
            ]

            msg = f"Scan complete: {len(confirmed)} CONFIRMED · {len(fps)} false positive(s) suppressed"
            if mitigated:
                msg += f" · {len(mitigated)} mitigated"
            self.engine.push_log("✔", "SCAN", msg, "green" if not confirmed else "amber")
            self.engine.push_log("ℹ", "REPORT", f"Updated {rep['path']}", "cyan")
            self.engine.refresh_from_disk()
        except Exception:
            tb = traceback.format_exc()
            self.engine.push_log("✖", "SCAN", tb.splitlines()[-1], "red", full_error=tb)
        finally:
            self.engine.scan_running = False
            self.engine.active_target = ""
            if not self.engine.continuous_running and not self.engine.verify_running:
                self.engine.activity_started_at = None
            self._op_lock.release()
            try:
                self.call_from_thread(self._refresh_ui_now)
            except RuntimeError:
                pass

    # --- Fast Single-Rule / All Re-Verification (`v` / `/verify <id|all>`) ---

    def _start_verify(self, target_id_or_all: str | None = None) -> None:
        self._run_verify_worker(target_id_or_all)

    @work(thread=True)
    def _run_verify_worker(self, target_id_or_all: str | None = None) -> None:
        if not self._op_lock.acquire(blocking=False):
            self.engine.push_log("ℹ", "BUSY", "Another check is already running.", "amber")
            return
        try:
            arg = (target_id_or_all or "").strip()
            if arg.lower() == "all":
                incidents_to_check = incident_ledger.query_incidents(status="open", ledger_path=self.ctx.ledger_path)
                if not incidents_to_check:
                    self.engine.push_log("✔", "VERIFY", "0 open incidents to verify.", "green")
                    return
            else:
                inc = incident_ledger.get_incident(arg, ledger_path=self.ctx.ledger_path) if arg else self._selected_incident
                if not inc or not inc.get("incident_id"):
                    self.engine.push_log("ℹ", "VERIFY", "Select a finding first or run `/verify all`.", "amber")
                    return
                incidents_to_check = [inc]

            self.engine.verify_running = True
            self.engine.activity_started_at = time.monotonic()
            eff_report_dir = (
                self.ctx.ledger_path.parent
                if self.ctx.ledger_path != config.INCIDENTS_LEDGER_FILE
                else config.REPORT_DIR
            )

            fixed_n = 0
            open_n = 0
            regressed_n = 0
            touched_targets: set[str] = set()

            for inc in incidents_to_check:
                iid = str(inc["incident_id"])
                rule = str(inc.get("vuln_class", "unknown"))
                self.engine.active_step_label = f"{iid} ({rule})"
                self.engine.session_checks = [
                    {"name": f"verify:{rule}", "status": "RUNNING", "detail": f"re-testing {iid}"},
                ]
                self.engine.push_log("▶", "VERIFY", f"Re-testing {iid} ({rule})...", "cyan")

                res = verifier.verify_single_incident(
                    inc,
                    scope_path=self.ctx.scope_path,
                    fetcher=self._url_fetcher,
                )
                if not res.get("ok"):
                    err = str(res.get("error") or "verification failed")
                    self.engine.session_checks = [{"name": f"verify:{rule}", "status": "ERROR", "detail": err[:65]}]
                    self.engine.push_log("✖", "VERIFY", f"{iid}: {err}", "red", full_error=err)
                    continue

                incident_ledger.update_incident_verification(
                    iid,
                    passed=bool(res["passed"]),
                    evidence_snippet=str(res.get("evidence") or ""),
                    affected_paths=res.get("failing_paths") or None,
                    ledger_path=self.ctx.ledger_path,
                )
                touched_targets.add(str(inc.get("target") or ""))
                tr = str(res["transition"]).upper()
                if tr == "FIXED":
                    fixed_n += 1
                    st_style = "green"
                elif tr == "REGRESSED":
                    regressed_n += 1
                    st_style = "red"
                else:
                    open_n += 1
                    st_style = "amber"
                self.engine.session_checks = [
                    {"name": f"verify:{rule}", "status": "COMPLETE", "detail": f"{iid} -> {tr}"},
                ]
                self.engine.push_log(
                    "✔" if res["passed"] else "✖",
                    "VERIFY",
                    f"{iid} ({rule}): {tr} ({res['previous_status'].upper()} -> {res['new_status'].upper()})",
                    st_style,
                )

            for tgt in sorted(t for t in touched_targets if t):
                rep = security_report.generate_domain_security_report(
                    tgt,
                    ledger_path=self.ctx.ledger_path,
                    scope_path=self.ctx.scope_path,
                    report_dir=eff_report_dir,
                    false_positives=self.engine.false_positives or None,
                )
                self.engine.last_report_path = str(rep["path"])
                self.engine.last_report_updated = time.strftime("%Y-%m-%d %H:%M:%S")
                self.engine.push_log("ℹ", "REPORT", f"Refreshed {rep['path']}", "cyan")

            if len(incidents_to_check) > 1:
                self.engine.push_log(
                    "ℹ",
                    "VERIFY",
                    f"Checked {len(incidents_to_check)}: FIXED={fixed_n} · STILL OPEN={open_n} · REGRESSED={regressed_n}",
                    "green" if open_n == 0 and regressed_n == 0 else "amber",
                )
            self.engine.refresh_from_disk()
        except Exception:
            tb = traceback.format_exc()
            self.engine.push_log("✖", "VERIFY", tb.splitlines()[-1], "red", full_error=tb)
        finally:
            self.engine.verify_running = False
            self.engine.active_step_label = ""
            if not self.engine.continuous_running and not self.engine.scan_running:
                self.engine.activity_started_at = None
            self._op_lock.release()
            try:
                self.call_from_thread(self._refresh_ui_now)
            except RuntimeError:
                pass

    def _refresh_ui_now(self) -> None:
        self.engine.drain_queue()
        self._render_all()
        self._flush_event_log()

    # --- Continuous autonomous loop (`p` / `/auto`) ---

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
                cur_state = probe_loop.load_probe_state(self.ctx.probe_state_path)
                cb = probe_loop.get_circuit_breaker_status(cur_state)
                if cur_state.get("circuit_open"):
                    if cb["manual_resume"]:
                        self.engine.push_log(
                            "✖",
                            "CIRCUIT BREAKER",
                            f"PAUSED (MANUAL RESUME) after {cb['retry_count']}/{cb['max_retries']} failed recovery probes. Run '/cb reset'.",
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
                                f"CB OPEN ({(cb['trip_kind'] or 'fault').upper()}) — cooling down {cb['cooldown_remaining_s']}s before HALF-OPEN probe.",
                                "amber",
                            )
                        self._bg_stop.wait(1.0)
                        continue

                wait_s = max(2, interval)
                if self._op_lock.acquire(blocking=False):
                    should_break = False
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
                                "AUTO",
                                f"Pass #{st.get('pass_count', '?')} ({res.get('item_id')}) complete",
                                "green",
                            )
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
        self.engine.push_log("▶", "AUTO", f"Autonomous loop started (interval={interval}s).", "cyan")
        return f"Autonomous loop started (every {interval}s)."

    def _stop_auto_loop(self) -> str:
        if not (self._bg_thread and self._bg_thread.is_alive()):
            self.engine.continuous_running = False
            return "Autonomous loop is not running."
        self._bg_stop.set()
        self.engine.continuous_running = False
        self.ctx.phase = "idle"
        self.engine.push_log("ℹ", "AUTO", "Stopped autonomous loop.", "amber")
        return "Stopped autonomous loop."

    # --- 4Hz Reactive UI Tick ---

    def _on_tick(self) -> None:
        self.engine.step_tick()
        self._disk_refresh_ticks += 1
        if self._disk_refresh_ticks >= 12:
            self._disk_refresh_ticks = 0
            self.engine.refresh_from_disk()
        self._render_all()
        self._flush_event_log()

    def _render_all(self) -> None:
        self._render_header()
        self._render_incidents_pane()
        self._render_status_pane()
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
            t.append("   Running non-interactive read-only local CLI in background.", style="#64748B")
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
            lines = self._ai_text.splitlines()
            for idx, ln in enumerate(lines):
                stripped = ln.strip()
                if stripped.startswith(("1.", "2.", "3.", "What's Happening", "Key Risks", "Recommended Next")):
                    t.append(ln, style="bold #22D3EE")
                elif stripped.startswith(("-", "•", "*")):
                    t.append(ln, style="#E2E8F0")
                else:
                    t.append(ln, style="#CBD5E1")
                if idx < len(lines) - 1:
                    t.append("\n")
            t.append(f"\n  — via {agent_lbl} in {self._ai_elapsed_s:.1f}s (r:refresh · c:copy)", style="#64748B")
            body_w.update(t)
            return

        body_w.update(Text(" Press 'r' to interpret the current live Frugal snapshot.", style="#64748B"))

    def _toggle_ai_panel(self, *, force_open: bool = False, force_refresh: bool = False, agent_override: str | None = None) -> None:
        pane = self.query_one("#pane-ai", Vertical)
        if agent_override:
            self._ai_agent_override = agent_override

        if self._ai_visible and not force_open and not force_refresh:
            self._ai_visible = False
            if self._ai_cancel_event is not None:
                self._ai_cancel_event.set()
            self._ai_running = False
            pane.remove_class("visible")
            self.query_one("#incident-list", ListView).focus()
            return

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

    # --- Rendering: Compact Header, Findings Pane, Status & Report Pane ---

    def _render_header(self) -> None:
        e = self.engine
        left = Text()
        left.append("FRUGAL • ", style="bold #22D3EE")
        if e.scope_status == "OK":
            left.append(f"Target: {e.target_display}", style="#E2E8F0")
        else:
            left.append(f"Target: {e.target_display} ", style="bold #EF4444")
            left.append(f"[{e.scope_status}]", style="bold #EF4444")
        self.query_one("#hdr-left", Static).update(left)

        center = Text()
        hpct = e.health_pct()
        hpct_str = f"{hpct}%" if hpct is not None else "--"
        hpct_style = "#64748B" if hpct is None else ("bold #22C55E" if hpct >= 80 else ("bold #F59E0B" if hpct >= 50 else "bold #EF4444"))
        if e.circuit_state == "PAUSED" or e.circuit_manual_resume:
            cb_style, cb_lbl = "bold #EF4444", "PAUSED (MANUAL RESUME)"
        elif e.circuit_state == "OPEN":
            kind_lbl = (e.circuit_trip_kind or "TRIPPED").upper()
            cd_str = f" · {e.circuit_cooldown_remaining_s}s" if e.circuit_cooldown_remaining_s > 0 else ""
            cb_style = "bold #F59E0B" if e.circuit_trip_kind == "latency" else "bold #EF4444"
            cb_lbl = f"OPEN ({kind_lbl}{cd_str})"
        elif e.circuit_state == "HALF-OPEN":
            cb_style, cb_lbl = "bold #FACC15", "HALF-OPEN"
        else:
            cb_style, cb_lbl = "bold #22C55E", "CLOSED"
        center.append("HEALTH: ", style="#94A3B8")
        center.append(hpct_str, style=hpct_style)
        center.append("  •  CB: ", style="#64748B")
        center.append(cb_lbl, style=cb_style)
        self.query_one("#hdr-center-left", Static).update(center)

        right = Text()
        blink_on = (e.tick // 2) % 2 == 0
        if e.scope_status != "OK":
            dot, mode_lbl, m_style = ("●" if blink_on else "○"), "HALTED", "bold #EF4444"
        elif e.scan_running:
            dot, mode_lbl, m_style = ("●" if blink_on else "○"), "SCANNING", "bold #22D3EE"
        elif e.verify_running:
            dot, mode_lbl, m_style = ("●" if blink_on else "○"), "VERIFYING", "bold #22D3EE"
        elif e.continuous_running:
            dot, mode_lbl, m_style = ("●" if blink_on else "○"), "AUTO", "bold #22C55E"
        elif e.active_tool_id:
            dot, mode_lbl, m_style = ("●" if blink_on else "○"), "SCANNING", "bold #22D3EE"
        else:
            dot, mode_lbl, m_style = "●", "IDLE", "#64748B"
        right.append(f"{dot} {mode_lbl}", style=m_style)
        right.append(f" • {time.strftime('%H:%M:%S')}", style="#94A3B8")
        self.query_one("#hdr-right", Static).update(right)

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

        # Show CONFIRMED incidents (open first, then mitigated); optionally append suppressed false positives on `f`
        fps = e.false_positives if self._show_false_positives else []
        sig: list[tuple[Any, ...]] = [
            (
                "INC",
                str(inc.get("incident_id", "")),
                str(inc.get("severity", "")),
                str(inc.get("status", "")),
                tuple(inc.get("affected_paths") or []),
            )
            for inc in e.incidents
        ]
        for fp in fps:
            sig.append(("FP", str(fp.get("path", "")), str(fp.get("rule_id", "")), str(fp.get("reason", ""))))

        lv = self.query_one("#incident-list", ListView)
        if sig != self._last_findings_sig:
            prev_idx = lv.index or 0
            lv.clear()
            rows_meta: list[tuple[dict[str, Any], bool]] = []
            if not e.incidents and not fps:
                empty_txt = Text("  0 confirmed findings — press 's' to run a verified scan.", style="#64748B")
                lv.append(IncidentItem({}, empty_txt))
                self._selected_incident = None
                self._selected_is_fp = False
            else:
                for inc in e.incidents:
                    sev = str(inc.get("severity", "info")).lower()
                    sev_short = SEVERITY_SHORT.get(sev, sev[:4].upper())
                    sev_style = SEVERITY_COLORS.get(sev, "#94A3B8")
                    iid = str(inc.get("incident_id", "INC-?"))
                    rule = str(inc.get("vuln_class", "unknown"))
                    status = str(inc.get("status", "open")).upper()
                    paths = security_report._incident_paths(inc)
                    p_lbl = f"{len(paths)} path{'s' if len(paths) != 1 else ''}"

                    row = Text()
                    row.append(f"[{sev_short}] ", style=sev_style)
                    row.append(f"{iid} ", style="bold #CBD5E1")
                    row.append("· ", style="#475569")
                    row.append(f"{rule:<24} ", style="#E2E8F0" if status == "OPEN" else "#64748B")
                    row.append(f"· {p_lbl:<9} ", style="#94A3B8")
                    st_color = "#22C55E" if status == "MITIGATED" else ("#EF4444" if sev == "critical" else "#F59E0B")
                    row.append(f"[{status}]", style=f"bold {st_color}")
                    lv.append(IncidentItem(inc, row, is_false_positive=False))
                    rows_meta.append((inc, False))

                for fp in fps:
                    row = Text()
                    row.append("[FP  ] ", style="#64748B")
                    row.append(f"{str(fp.get('path', '?')):<16} ", style="#94A3B8")
                    row.append("· ", style="#475569")
                    row.append(f"{str(fp.get('rule_id', '')):<20} ", style="#64748B")
                    row.append(f"· {fp.get('reason', 'soft-404')}", style="#475569")
                    lv.append(IncidentItem(fp, row, is_false_positive=True))
                    rows_meta.append((fp, True))

                clamped = min(prev_idx, len(rows_meta) - 1)
                lv.index = clamped
                self._selected_incident, self._selected_is_fp = rows_meta[clamped]
            self._last_findings_sig = sig

        # Muted summary footer for suppressed false positives + quick action hint
        footer = Text()
        n_fp = len(e.false_positives)
        if n_fp > 0:
            if self._show_false_positives:
                footer.append(f"Showing {n_fp} suppressed soft-404 false positive(s) — press 'f' to hide", style="#94A3B8")
            else:
                footer.append(f"{n_fp} soft-404 false positive(s) suppressed — press 'f' to view", style="#64748B")
        elif self._selected_incident and self._selected_incident.get("incident_id"):
            paths = security_report._incident_paths(self._selected_incident)
            footer.append(f"{self._selected_incident['incident_id']} ", style="bold #22D3EE")
            footer.append(f"({', '.join(paths[:4])}) ", style="#94A3B8")
            footer.append("— Enter:details · v:verify · c:copy", style="#64748B")
        else:
            footer.append("Press 's' to scan target · 'v' to verify · '/' for commands", style="#64748B")
        self.query_one("#incident-footer", Static).update(footer)

    def _render_status_pane(self) -> None:
        e = self.engine
        # 1. Crisp Claude-style animated status widget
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

        st_w = self.query_one("#status-widget", Static)
        max_w = max(20, (st_w.size.width or 40) - 5)
        st_txt = Text()
        st_txt.append(f" {glyph} ", style=glyph_style)
        st_txt.append(f"{phase_label}\n", style=phase_style)
        st_txt.append(f"   {fit_text(detail_line, max_w, pad=False)}", style=detail_style)
        st_w.update(st_txt)

        # 2. Session Checks (ONLY checks currently running or completed this session — NO idle boilerplate)
        chk_txt = Text()
        spin = SPINNER_FRAMES[e.tick % len(SPINNER_FRAMES)]
        active_tools = [t for t in e.tool_states.values() if t.status != "PENDING"]

        if not e.session_checks and not active_tools:
            chk_txt.append("Session Checks\n", style="bold #94A3B8")
            chk_txt.append("  Idle — press 's' to run a verified scan.\n", style="#64748B")
            if e.scope_status != "OK":
                chk_txt.append("  Run `/target <url>` to authorize a target.", style="#F59E0B")
        else:
            chk_txt.append("Session Checks\n", style="bold #94A3B8")
            for chk in e.session_checks:
                st = chk.get("status", "COMPLETE")
                if st == "RUNNING":
                    chk_txt.append(f" {spin} ", style="bold #22D3EE")
                    chk_txt.append(f"{chk['name']} ", style="bold #FFFFFF")
                elif st == "ERROR":
                    chk_txt.append(" ✖ ", style="bold #EF4444")
                    chk_txt.append(f"{chk['name']} ", style="bold #EF4444")
                else:
                    chk_txt.append(" ✔ ", style="bold #22C55E")
                    chk_txt.append(f"{chk['name']} ", style="#E2E8F0")
                if chk.get("detail"):
                    chk_txt.append(f"· {chk['detail']}", style="#94A3B8")
                chk_txt.append("\n")

            for t in active_tools:
                if t.status == "EXECUTING":
                    chk_txt.append(f" {spin} ", style="bold #22D3EE")
                    chk_txt.append(f"{t.tool_id} ", style="bold #FFFFFF")
                    chk_txt.append(f"· {t.step_label or 'running'}\n", style="#94A3B8")
                elif t.status == "COMPLETE":
                    chk_txt.append(" ✔ ", style="bold #22C55E")
                    chk_txt.append(f"{t.tool_id} ", style="#E2E8F0")
                    ms_txt = f"{t.elapsed_ms}ms · " if t.elapsed_ms is not None else ""
                    chk_txt.append(f"· {ms_txt}{t.findings_count} finding(s)\n", style="#94A3B8")
                elif t.status in ("TIMEOUT", "MISSING_IMAGE", "ERROR"):
                    icon = "⏱" if t.status == "TIMEOUT" else ("📦" if t.status == "MISSING_IMAGE" else "✖")
                    col = "#F59E0B" if t.status != "ERROR" else "#EF4444"
                    chk_txt.append(f" {icon} ", style=f"bold {col}")
                    chk_txt.append(f"{t.tool_id} ", style=f"bold {col}")
                    chk_txt.append(f"· {t.error_summary or t.status}\n", style=col)
        self.query_one("#checks-body", Static).update(chk_txt)

        # 3. Live security_report.md path & last-updated timestamp (ZERO IGM noise)
        rep_txt = Text()
        rep_txt.append("Security Report\n", style="bold #22D3EE")
        if e.last_report_path:
            short_p = e.last_report_path
            try:
                rel = Path(short_p).relative_to(Path.cwd())
                short_p = f"./{rel}"
            except ValueError:
                pass
            rep_txt.append(f"  {fit_text(short_p, max_w + 2, pad=False)}\n", style="#E2E8F0")
            upd = e.last_report_updated or "ready"
            rep_txt.append(f"  Updated: {upd} · press 'r'", style="#64748B")
        else:
            rep_txt.append("  No domain report yet — press 's' to scan", style="#64748B")
        self.query_one("#report-status", Static).update(rep_txt)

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
        if isinstance(item, IncidentItem) and item.incident:
            self._selected_incident = item.incident
            self._selected_is_fp = item.is_false_positive
        else:
            self._selected_incident = None
            self._selected_is_fp = False
        self._render_incidents_pane()

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        item = event.item
        if not isinstance(item, IncidentItem) or not item.incident:
            return
        if item.is_false_positive:
            fp = item.incident
            lines = [
                f"Path       : {fp.get('path', '?')}",
                f"Rule       : {fp.get('rule_id', '?')}",
                f"HTTP Code  : {fp.get('status_code', 0)} ({fp.get('content_type') or 'unknown'})",
                f"Verdict    : FALSE_POSITIVE",
                f"Reason     : {fp.get('reason', 'matches soft-404 baseline')}",
                "",
                "Evidence:",
                verifier.redact_secrets(str(fp.get("evidence_snippet") or "")),
            ]
            self.push_screen(DetailModal(f"Suppressed False Positive {fp.get('path', '')}", lines))
            return

        if item.incident.get("incident_id"):
            iid = str(item.incident["incident_id"])
            self.push_screen(
                DetailModal(
                    f"Incident {iid}",
                    format_incident_detail_lines(item.incident),
                    verify_callback=lambda _id=iid: self._start_verify(_id),
                )
            )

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

    def _open_igm_modal(self) -> None:
        e = self.engine
        lines = ["=== Self-Improvement Pipeline (IGM) ===", ""]
        if e.upgrade_requests:
            lines.append(f"Pending Upgrade Requests ({len(e.upgrade_requests)}):")
            for req in e.upgrade_requests:
                lines.append(f"  - {req.get('request_id')} [{req.get('friction_type')}] -> {req.get('arsenal_item_id')}")
                lines.append(f"    {req.get('evidence_summary', '')[:120]}")
            lines.append("")
            lines.append(f"Run `/igm eval {e.upgrade_requests[0].get('request_id')}` to evaluate through the 4-gate IEM harness.")
        else:
            lines.append("No pending UPGRADE_REQUEST-* items in candidates/.")
        lines.append("")
        lines.append("4-Gate Harness Status:")
        for g in e.igm.gates:
            lines.append(f"  Gate {g.gate_no} ({g.name}): [{g.status}] {g.detail}")
        lines.append(f"  Status: {e.igm.banner}")
        lines.append("")
        if e.last_deploy:
            lines.append(f"Last deploy: {e.last_deploy.get('deploy_id')} ({e.last_deploy.get('verdict_id')})")
        else:
            lines.append("Deployments: none recorded")
        self.push_screen(DetailModal("IGM Self-Improvement Pipeline", lines))

    def _open_report_action(self, mode: str = "show") -> None:
        eff_report_dir = (
            self.ctx.ledger_path.parent
            if self.ctx.ledger_path != config.INCIDENTS_LEDGER_FILE
            else config.REPORT_DIR
        )
        target = self.engine.target_display if self.engine.target_display != "UNCONFIGURED" else None
        rep = security_report.generate_domain_security_report(
            target,
            ledger_path=self.ctx.ledger_path,
            scope_path=self.ctx.scope_path,
            report_dir=eff_report_dir,
            snapshot=(mode == "snapshot"),
            false_positives=self.engine.false_positives or None,
        )
        rep_path = Path(rep["path"])
        self.engine.last_report_path = str(rep_path)
        self.engine.last_report_updated = time.strftime("%Y-%m-%d %H:%M:%S")
        ok, via = copy_text_to_clipboard(self, str(rep_path))
        if ok:
            self.notify(f"Report path copied ({via}): {rep_path}", severity="information", timeout=2.5)
        self.engine.emit("✔", "REPORT", f"{rep_path} ({rep['open_count']} open, {rep['mitigated_count']} mitigated)", "green")
        self._render_status_pane()
        self._flush_event_log()

        if mode == "path":
            return
        if mode == "json":
            payload = {k: (str(v) if isinstance(v, Path) else v) for k, v in rep.items()}
            self.push_screen(DetailModal(f"Security Report JSON ({rep['domain']})", json.dumps(payload, indent=2).splitlines()))
            return
        self.push_screen(DetailModal(f"Security Report — {rep['domain']}", rep_path.read_text(encoding="utf-8").splitlines()))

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
        elif event.character == "s":
            event.prevent_default()
            self._start_verified_scan()
        elif event.character == "v":
            event.prevent_default()
            if self._selected_incident and not self._selected_is_fp and self._selected_incident.get("incident_id"):
                self._start_verify(str(self._selected_incident["incident_id"]))
            else:
                self._start_verify("all")
        elif event.character == "f":
            event.prevent_default()
            self._show_false_positives = not self._show_false_positives
            self._last_findings_sig = []
            self._render_incidents_pane()
            if self.engine.false_positives:
                state_lbl = "showing" if self._show_false_positives else "hiding"
                self.notify(f"{state_lbl.capitalize()} {len(self.engine.false_positives)} suppressed false positive(s)", timeout=2.0)
            else:
                self.notify("No suppressed false positives in this session (press 's' to scan)", timeout=2.0)
        elif event.character == "r":
            event.prevent_default()
            if self._ai_visible and self._ai_is_focused():
                self._toggle_ai_panel(force_open=True, force_refresh=True)
            else:
                self._open_report_action("show")
        elif event.character == "o":
            event.prevent_default()
            if self.engine.circuit_state in ("OPEN", "PAUSED") or self.engine.circuit_manual_resume:
                self.engine.emit("ℹ", "CIRCUIT BREAKER", "Manual override via 'o' -> resetting breaker to CLOSED.", "cyan")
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
        elif event.character == "a":
            event.prevent_default()
            self._toggle_ai_panel()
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
        if self._ai_visible and self._ai_is_focused() and (self._ai_text or self._ai_error):
            payload = self._ai_text or str(self._ai_error)
            label = f"AI interpretation ({self._ai_agent_label})"
        elif self._selected_incident and not self._selected_is_fp and self._selected_incident.get("incident_id"):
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
        stripped = raw.strip()
        low = stripped.lower()
        parts = stripped.split()

        if low in ("/quit", "/exit", "quit", "exit"):
            self.exit(0)
            return
        if low == "/errors":
            self._open_errors_modal()
            return
        if low == "/scan" or low.startswith("/scan "):
            target_arg = parts[1] if len(parts) > 1 else None
            self._start_verified_scan(target_arg)
            return
        if low == "/verify" or low.startswith("/verify "):
            arg = parts[1] if len(parts) > 1 else None
            self._start_verify(arg)
            return
        if low == "/report" or low.startswith("/report "):
            mode = parts[1].lower() if len(parts) > 1 else "show"
            self._open_report_action(mode)
            return
        if low == "/auto":
            if self._bg_thread and self._bg_thread.is_alive():
                self._run_slash_worker("/probe stop")
            else:
                self._run_slash_worker("/probe start 10")
            return
        if low == "/igm" or low.startswith("/igm "):
            sub = parts[1].lower() if len(parts) > 1 else "status"
            if sub == "status":
                self._open_igm_modal()
                return
            if sub == "eval":
                req_id = parts[2] if len(parts) > 2 else (
                    self.engine.upgrade_requests[0]["request_id"] if self.engine.upgrade_requests else ""
                )
                if not req_id:
                    self._open_igm_modal()
                    return
                self._run_slash_worker(f"/upgrades eval {req_id}")
                return
            self._open_igm_modal()
            return
        if low.startswith("/target ") and len(parts) == 2 and parts[1].lower() not in ("show", "set", "verify", "clear"):
            # Shorthand: `/target https://example.com` -> `/target set https://example.com`
            self._run_slash_worker(f"/target set {parts[1]}")
            return
        if low == "/ai" or low.startswith("/ai "):
            arg = parts[1].lower() if len(parts) > 1 else ""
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
        self._run_slash_worker(stripped)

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

            for extra_line in buf.getvalue().splitlines()[:4]:
                if extra_line.strip():
                    self.engine.push_log("ℹ", "OUT", extra_line.strip(), "dim")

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
    """Launch the clean findings-first Textual TUI. Falls back to REPL when non-TTY."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        from ..repl.session import run_session

        return run_session()
    app = FrugalTextualApp(ctx=ctx)
    rc = app.run()
    return int(rc) if isinstance(rc, int) else 0
