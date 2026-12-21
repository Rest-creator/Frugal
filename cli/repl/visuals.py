"""Terminal visualizations, Unicode sparklines, gate pipelines, and live spinners.

Stdlib-only (`shutil`, `sys`, `threading`, `time`) + `frugal_tui` ANSI helpers.
Scales cleanly from 80 to 160+ columns and degrades gracefully when piped.
"""
from __future__ import annotations

import shutil
import sys
import threading
import time
from typing import TextIO

import frugal_tui as tui

SPARK_BLOCKS = "▁▂▃▄▅▆▇█"
SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
CYAN = "38;2;90;200;240"
SEV_ORDER = ("critical", "high", "medium", "low", "info")
SEV_COLORS = {
    "critical": tui.RED,
    "high": tui.RED,
    "medium": tui.AMBER,
    "low": CYAN,
    "info": tui.DIM,
}


def term_width(default: int = 100) -> int:
    try:
        cols = shutil.get_terminal_size((default, 24)).columns
        return max(60, min(cols, 160))
    except OSError:
        return default


def is_tty(stream: TextIO | None = None) -> bool:
    s = stream or sys.stdout
    return bool(getattr(s, "isatty", lambda: False)())


def _c(text: str, code: str, *, color: bool) -> str:
    return tui.style(text, code) if color else text


def render_severity_bars(incidents: list[dict], *, width: int | None = None, color: bool | None = None) -> str:
    """Render proportional horizontal block bars (█/░) for incident severities."""
    use_color = is_tty() if color is None else color
    bar_width = max(14, min(32, (width or term_width()) - 48))

    open_counts = {s: 0 for s in SEV_ORDER}
    mit_counts = {s: 0 for s in SEV_ORDER}
    for inc in incidents:
        sev = str(inc.get("severity", "medium")).lower()
        if sev not in open_counts:
            sev = "medium"
        if inc.get("status") == "mitigated":
            mit_counts[sev] += 1
        else:
            open_counts[sev] += 1

    total = len(incidents)
    max_bucket = max((open_counts[s] + mit_counts[s] for s in SEV_ORDER), default=0)
    lines = [_c("  Incident Severity Distribution", tui.WHITE_BOLD, color=use_color)]
    if total == 0:
        lines.append(_c("    (no incidents recorded yet)", tui.DIM, color=use_color))
        return "\n".join(lines)

    for sev in SEV_ORDER:
        o_cnt, m_cnt = open_counts[sev], mit_counts[sev]
        bucket = o_cnt + m_cnt
        pct = (bucket / total) * 100.0 if total else 0.0
        filled_open = int(round((o_cnt / max_bucket) * bar_width)) if max_bucket else 0
        filled_mit = int(round((m_cnt / max_bucket) * bar_width)) if max_bucket else 0
        if o_cnt > 0 and filled_open == 0:
            filled_open = 1
        if m_cnt > 0 and filled_mit == 0:
            filled_mit = 1
        total_filled = min(bar_width, filled_open + filled_mit)
        empty = max(0, bar_width - total_filled)

        bar_open = _c("█" * min(filled_open, bar_width), SEV_COLORS[sev], color=use_color)
        rem_mit = max(0, total_filled - min(filled_open, bar_width))
        bar_mit = _c("▓" * rem_mit, tui.EMERALD, color=use_color)
        bar_empty = _c("░" * empty, tui.DIM_DARK, color=use_color)
        label = f"{sev.upper():<8}"
        lines.append(
            f"    {_c(label, SEV_COLORS[sev], color=use_color)}  {bar_open}{bar_mit}{bar_empty}  "
            f"{bucket:>3} ({pct:4.1f}%)  {_c(f'open:{o_cnt} mit:{m_cnt}', tui.DIM, color=use_color)}"
        )
    return "\n".join(lines)


def render_latency_sparkline(
    history: list[dict],
    *,
    breaker_threshold_ms: int = 3000,
    color: bool | None = None,
) -> str:
    """Render Unicode sparkline (▁▂▃▄▅▆▇█) of recent probe latencies + outcome markers."""
    use_color = is_tty() if color is None else color
    lines = [_c("  Probe Latency & Pass Timeline", tui.WHITE_BOLD, color=use_color)]
    if not history:
        lines.append(_c("    (no probe passes recorded yet — run `/probe once`)", tui.DIM, color=use_color))
        return "\n".join(lines)

    recent = history[-24:]
    latencies = [max(0, int(h.get("latency_ms", 0))) for h in recent]
    lo, hi = min(latencies), max(latencies)
    avg = int(sum(latencies) / len(latencies)) if latencies else 0
    span = max(1, hi - lo)

    spark_chars: list[str] = []
    markers: list[str] = []
    for item, ms in zip(recent, latencies):
        idx = int(((ms - lo) / span) * (len(SPARK_BLOCKS) - 1)) if hi > lo else 0
        ch = SPARK_BLOCKS[max(0, min(len(SPARK_BLOCKS) - 1, idx))]
        if ms >= breaker_threshold_ms:
            spark_chars.append(_c(ch, tui.RED, color=use_color))
        elif ms >= breaker_threshold_ms * 0.6:
            spark_chars.append(_c(ch, tui.AMBER, color=use_color))
        else:
            spark_chars.append(_c(ch, tui.EMERALD, color=use_color))

        outcome = str(item.get("outcome", "clean"))
        if outcome == "error":
            markers.append(_c("✖", tui.RED, color=use_color))
        elif outcome == "friction":
            markers.append(_c("⚡", tui.AMBER, color=use_color))
        elif outcome == "incident":
            markers.append(_c("▲", tui.RED, color=use_color))
        else:
            markers.append(_c("●", tui.EMERALD, color=use_color))

    lines.append(f"    Latency : {''.join(spark_chars)}  min={lo}ms avg={avg}ms max={hi}ms (breaker>{breaker_threshold_ms}ms)")
    lines.append(f"    Passes  : {''.join(markers)}  {_c('● clean  ▲ incident  ⚡ friction  ✖ error', tui.DIM, color=use_color)}")
    return "\n".join(lines)


def render_gate_pipeline(verdict: dict | None, *, color: bool | None = None) -> str:
    """Render the 4-gate IEM pipeline + human approval stage."""
    use_color = is_tty() if color is None else color
    gate_labels = [
        ("GATE-1-STATIC-SAFETY", "Gate 1: AST/Schema"),
        ("GATE-2-SCOPE-ALLOWLIST", "Gate 2: Scope"),
        ("GATE-3-BLAST-RADIUS-LIVENESS", "Gate 3: Sandbox Liveness"),
        ("GATE-4-SIGNAL-QUALITY", "Gate 4: Signal"),
    ]
    if verdict is None:
        stages = [f"[· {lbl}]" for _, lbl in gate_labels] + ["[· Human Gate]"]
        return "  " + " -> ".join(stages)

    by_id = {g.get("test_id"): g for g in verdict.get("benchmark_results", [])}
    parts: list[str] = []
    for gid, lbl in gate_labels:
        g = by_id.get(gid)
        if g is None:
            parts.append(_c(f"[· {lbl}]", tui.DIM, color=use_color))
        elif g.get("pass"):
            parts.append(_c(f"[✓ {lbl}]", tui.EMERALD, color=use_color))
        else:
            parts.append(_c(f"[✖ {lbl}]", tui.RED, color=use_color))

    v_state = verdict.get("verdict")
    if v_state == "approved_for_human_review":
        parts.append(_c("[⏳ Human Gate]", tui.AMBER, color=use_color))
    else:
        parts.append(_c("[✖ Rejected]", tui.RED, color=use_color))
    return "  " + " -> ".join(parts)


class LiveSpinner:
    """Thread-safe Braille spinner with elapsed timer and live status text."""

    def __init__(self, message: str = "Working...", *, stream: TextIO | None = None, interval: float = 0.08) -> None:
        self._stream = stream or sys.stdout
        self._interval = interval
        self._message = message
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = 0.0
        self._tty = is_tty(self._stream)

    def update(self, message: str) -> None:
        with self._lock:
            self._message = message

    def _render_loop(self) -> None:
        idx = 0
        while not self._stop_evt.is_set():
            elapsed = time.monotonic() - self._started
            with self._lock:
                msg = self._message
            frame = SPINNER_FRAMES[idx % len(SPINNER_FRAMES)]
            line = f"\r  {tui.style(frame, tui.EMERALD)} {msg} {tui.style(f'[{elapsed:.1f}s]', tui.DIM)}\033[K"
            try:
                self._stream.write(line)
                self._stream.flush()
            except OSError:
                break
            idx += 1
            self._stop_evt.wait(self._interval)

    def start(self) -> "LiveSpinner":
        self._started = time.monotonic()
        self._stop_evt.clear()
        if self._tty:
            self._thread = threading.Thread(target=self._render_loop, daemon=True)
            self._thread.start()
        return self

    def stop(self, final_line: str | None = None) -> None:
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        if self._tty:
            self._stream.write("\r\033[K")
            if final_line:
                self._stream.write(final_line + "\n")
            self._stream.flush()
        elif final_line:
            self._stream.write(final_line + "\n")
            self._stream.flush()

    def __enter__(self) -> "LiveSpinner":
        return self.start()

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.stop()
