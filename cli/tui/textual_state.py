"""Live-only reactive state engine for FRUGAL V1.4 Textual TUI.

Strictly reflects real Phase 1-3 backend state:
  - Target, scope allowlist, and rate caps from `config.py` / `scope.py`
  - SHA-256 protected benchmark integrity from `iem/integrity_check.py`
  - Docker sandbox container health from `sandbox/runner.py`
  - Real per-probe latencies, pass/error counters, and circuit breaker from
    `orchestrator/probe_loop.py` and `prober/adversarial_runner.py`
  - Dynamic arsenal tool statuses from `arsenal/registry.py`
  - Deduplicated incidents from `reporter/incident_ledger.py`
  - Real upgrade requests, 4-gate `scenario_harness/` outcomes, `deploy_actor/`
    version ledger, and `orchestrator/state.json` job statuses

Zero mock/demo data, zero synthetic waveforms, zero hardcoded targets.
"""
from __future__ import annotations

import json
import math
import queue
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from orchestrator import probe_loop  # noqa: E402
from reporter import incident_ledger  # noqa: E402
from sandbox import runner as sandbox_runner  # noqa: E402

from .commands import TuiContext

SPINNER_FRAMES: tuple[str, ...] = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
CLAUDE_GLYPHS: tuple[str, ...] = ("·", "✢", "✳", "✶", "✻", "✽", "✻", "✶", "✳", "✢")


@dataclass
class SwarmToolState:
    tool_id: str
    kind: str  # "profile" | "probe" | "chain"
    version: str
    source: str  # "default" | "upgraded"
    status: str = "PENDING"  # "PENDING" | "EXECUTING" | "COMPLETE" | "TIMEOUT" | "MISSING_IMAGE" | "ERROR"
    step_label: str = ""
    target_endpoint: str = ""
    findings_count: int = 0
    elapsed_ms: int | None = None
    error_summary: str = ""


@dataclass
class IgmGateState:
    gate_no: int
    test_id: str
    name: str
    status: str  # "PENDING" | "RUNNING" | "PASSED" | "FAILED"
    detail: str


@dataclass
class IgmPipelineState:
    request_id: str = ""
    friction_type: str = ""
    target_arsenal_id: str = ""
    candidate_id: str = ""
    verdict_id: str = ""
    verdict_status: str = ""
    running: bool = False
    banner: str = "IDLE — No pending upgrade request"
    gates: list[IgmGateState] = field(
        default_factory=lambda: [
            IgmGateState(1, "GATE-1-STATIC-SAFETY", "POLICY (UPG-SAFETY-001)", "PENDING", "Awaiting candidate"),
            IgmGateState(2, "GATE-2-SCOPE-ALLOWLIST", "SCOPE / TEST HARNESS", "PENDING", "Awaiting candidate"),
            IgmGateState(3, "GATE-3-BLAST-RADIUS-LIVENESS", "SANDBOX / REGRESSION", "PENDING", "Awaiting candidate"),
            IgmGateState(4, "GATE-4-SIGNAL-QUALITY", "SIGNAL / PERFORMANCE", "PENDING", "Awaiting candidate"),
        ]
    )


@dataclass
class LogEvent:
    timestamp: str
    icon: str
    tag: str
    message: str
    style: str  # "cyan" | "red" | "amber" | "green" | "yellow" | "dim"
    error_ref: int | None = None


def check_iem_integrity_detailed() -> tuple[bool, int, int, list[str]]:
    """Verify protected benchmarks against manifest.json; return (ok, intact, total, problems)."""
    if str(ROOT / "iem") not in sys.path:
        sys.path.insert(0, str(ROOT / "iem"))
    import integrity_check  # noqa: E402

    ok, problems = integrity_check.check()
    total = 0
    try:
        manifest = json.loads(config.PROTECTED_MANIFEST_FILE.read_text())
        total = len(manifest.get("files", {}))
    except (OSError, json.JSONDecodeError):
        total = 0
    intact = total if ok else max(0, total - len(problems))
    return ok, intact, total, problems


def _summarize_error_line(err_text: str) -> str:
    """Extract the most informative single line from an error or Python traceback."""
    lines = [ln.strip() for ln in str(err_text or "").splitlines() if ln.strip()]
    if not lines:
        return "execution failed"
    if any("Traceback (most recent call last):" in ln for ln in lines):
        return lines[-1]
    return lines[0]


class LiveTelemetryEngine:
    """Thread-safe live backend state aggregator for all 4 Frugal TUI panes."""

    ROLLING_WINDOW_S = 60.0

    def __init__(self, ctx: TuiContext) -> None:
        self.ctx = ctx
        self.tick = 0
        self.version = "FRUGAL V1.4"

        # Thread-safe inbound event queue drained by Textual's 4Hz timer
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue()

        # Real IEM protected benchmark seal
        self.iem_ok, self.iem_intact, self.iem_total, self.iem_problems = check_iem_integrity_detailed()

        # Real Docker sandbox health (populated asynchronously via check_sandbox_health)
        self.sandbox_ok: bool | None = None
        self.sandbox_detail: str = "checking sandbox..."

        # Real scope policy & target validation
        self.target_display: str = "UNCONFIGURED"
        self.scope_status: str = "UNCONFIGURED"  # "OK" | "UNCONFIGURED" | "OUT OF SCOPE"
        self.scope_reason: str = "No scope.json configured (fail-closed)."
        self.rps_cap: float = float(scope.DEFAULT_MAX_RPS)
        self.concurrency_cap: int = int(scope.DEFAULT_MAX_CONCURRENCY)

        # Real probe loop & circuit breaker state
        self.sweeps: int = 0
        self.cycle_no: int = 0
        self.probes_total: int = 0
        self.probes_pass: int = 0
        self.probes_err: int = 0
        self.circuit_state: str = "CLOSED"  # "CLOSED" | "OPEN" | "HALF-OPEN" | "PAUSED"
        self.circuit_trip_kind: str | None = None  # "latency" | "errors" | "unreachable" | None
        self.circuit_reason: str = ""
        self.circuit_cooldown_remaining_s: int = 0
        self.circuit_retry_count: int = 0
        self.circuit_max_retries: int = probe_loop.DEFAULT_CB_MAX_RETRIES
        self.circuit_manual_resume: bool = False
        self.circuit_opened_at: float | None = None
        self._cb_anchor_key: tuple[float | None, int] | None = None
        self._cb_cooldown_until_mono: float | None = None
        self._last_probe_state: dict[str, Any] = probe_loop.default_probe_state()
        self.continuous_running: bool = False
        self.active_tool_id: str | None = None
        self.active_step_label: str = ""
        self.active_target: str = ""
        self.activity_started_at: float | None = None
        self.last_finding_ts: float = 0.0
        self.last_report_path: str = ""
        self.last_report_updated: str = ""
        self.scan_running: bool = False
        self.verify_running: bool = False
        self.last_baseline: dict[str, Any] | None = None
        self.false_positives: list[dict[str, Any]] = []
        self.session_checks: list[dict[str, str]] = []

        # Real rolling 60s samples for RPS + persisted latency history for Braille graph
        self.latency_samples: deque[tuple[float, int, int]] = deque(maxlen=600)
        self.latency_history: deque[int] = deque(maxlen=120)

        # Dynamic arsenal tools keyed by ID (preserves registry order)
        self.arsenal_items: list[dict[str, Any]] = []
        self.tool_states: dict[str, SwarmToolState] = {}

        # Real incidents, upgrade requests, verdicts, deploy ledger, orchestrator jobs
        self.incidents: list[dict[str, Any]] = []
        self.upgrade_requests: list[dict[str, Any]] = []
        self.verdict_ids: list[str] = []
        self.last_deploy: dict[str, Any] | None = None
        self.orch_jobs_summary: str = "No orchestrator jobs"
        self.igm = IgmPipelineState()

        # Event stream & full error/traceback storage
        self.events: deque[LogEvent] = deque(maxlen=400)
        self._pending_events: deque[LogEvent] = deque(maxlen=400)
        self.error_details: dict[int, dict[str, str]] = {}
        self._next_error_id: int = 1
        self._error_log_path: Path = config.REPORTS_DIR / "tui_errors.log"
        self._seeded_audit_keys: set[tuple[str, str, str]] = set()

        self.refresh_from_disk(seed_audit=True)
        self._emit_startup_summary()

    # --- Thread-safe enqueue helpers (safe to call from any worker thread) ---

    def push_telemetry(self, payload: dict[str, Any]) -> None:
        self._queue.put({"_qtype": "telemetry", "payload": payload})

    def push_gate(self, gate_no: int, name: str, status: str, detail: str) -> None:
        self._queue.put({
            "_qtype": "gate",
            "gate_no": gate_no,
            "name": name,
            "status": status,
            "detail": detail,
        })

    def push_log(self, icon: str, tag: str, message: str, style: str = "cyan", *, full_error: str | None = None) -> None:
        self._queue.put({
            "_qtype": "log",
            "icon": icon,
            "tag": tag,
            "message": message,
            "style": style,
            "full_error": full_error,
        })

    def push_sandbox_health(self, ok: bool, detail: str) -> None:
        self._queue.put({"_qtype": "sandbox", "ok": ok, "detail": detail})

    # --- Sandbox probe (runs in background worker thread) ---

    def check_sandbox_health(self) -> tuple[bool, str]:
        ok, detail = sandbox_runner.docker_available()
        if not ok:
            self.push_sandbox_health(False, detail)
            self.push_log("✖", "SANDBOX", f"Docker sandbox unavailable: {detail}", "red", full_error=detail)
            return False, detail
        img = sandbox_runner.detect_python_image()
        if not img:
            msg = f"{detail} (no local Python sandbox image found)"
            self.push_sandbox_health(False, msg)
            self.push_log("✖", "SANDBOX", msg, "red", full_error=msg)
            return False, msg
        full_detail = f"{detail} · {img}"
        self.push_sandbox_health(True, full_detail)
        self.push_log("✔", "SANDBOX", f"Hardened container runtime ready ({full_detail})", "green")
        return True, full_detail

    # --- Direct UI-thread emission & error capture ---

    def emit(self, icon: str, tag: str, message: str, style: str = "cyan", *, error_ref: int | None = None) -> LogEvent:
        now_s = time.strftime("%H:%M:%S")
        if self.events:
            last = self.events[-1]
            if last.timestamp == now_s and last.tag == tag and last.message == message:
                return last
        ev = LogEvent(
            timestamp=now_s,
            icon=icon,
            tag=tag,
            message=message,
            style=style,
            error_ref=error_ref,
        )
        self.events.append(ev)
        self._pending_events.append(ev)
        return ev

    def record_error(self, tag: str, short_message: str, full_detail: str) -> LogEvent:
        err_id = self._next_error_id
        self._next_error_id += 1
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        self.error_details[err_id] = {
            "id": f"ERR-{err_id:03d}",
            "timestamp": ts,
            "tag": tag,
            "summary": short_message,
            "detail": full_detail,
        }
        try:
            self._error_log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._error_log_path, "a", encoding="utf-8") as fh:
                fh.write(f"[{ts}] [ERR-{err_id:03d}] [{tag}] {short_message}\n{full_detail}\n---\n")
        except OSError:
            pass
        one_line = " ".join(short_message.splitlines()).strip()
        if len(one_line) > 130:
            one_line = one_line[:127] + "..."
        return self.emit("✖", tag, f"[ERR-{err_id:03d}] {one_line} (press 'e' for full error)", "red", error_ref=err_id)

    def drain_events(self) -> list[LogEvent]:
        drained = list(self._pending_events)
        self._pending_events.clear()
        return drained

    # --- Queue draining & 4Hz tick ---

    def drain_queue(self) -> bool:
        """Process all queued backend messages; returns True if state changed."""
        changed = False
        while True:
            try:
                msg = self._queue.get_nowait()
            except queue.Empty:
                break
            changed = True
            qtype = msg.get("_qtype")
            if qtype == "sandbox":
                self.sandbox_ok = bool(msg.get("ok"))
                self.sandbox_detail = str(msg.get("detail") or "")
            elif qtype == "log":
                full_err = msg.get("full_error")
                if full_err:
                    self.record_error(str(msg["tag"]), str(msg["message"]), str(full_err))
                else:
                    self.emit(str(msg["icon"]), str(msg["tag"]), str(msg["message"]), str(msg.get("style", "cyan")))
            elif qtype == "gate":
                self._apply_gate_update(
                    int(msg["gate_no"]),
                    str(msg["name"]),
                    str(msg["status"]).upper(),
                    str(msg["detail"]),
                )
            elif qtype == "telemetry":
                self._apply_telemetry(msg["payload"])
        return changed

    def step_tick(self) -> bool:
        """Advance animation tick, drain backend queue, update live CB cooldown, and prune 60s RPS window."""
        self.tick += 1
        changed = self.drain_queue()
        self._prune_latency_window()
        self._refresh_cb_countdown()
        return changed

    def _refresh_cb_countdown(self) -> None:
        cb = probe_loop.get_circuit_breaker_status(self._last_probe_state)
        self.circuit_trip_kind = cb["trip_kind"]
        self.circuit_reason = cb["reason"]
        self.circuit_retry_count = int(cb["retry_count"])
        self.circuit_max_retries = int(cb["max_retries"])
        self.circuit_manual_resume = bool(cb["manual_resume"])
        self.circuit_opened_at = cb["opened_at"]

        if cb["state"] == "OPEN":
            anchor_key = (cb["opened_at"], cb["retry_count"])
            # Anchor monotonic deadline ONCE per (opened_at, retry_count) — never reset while OPEN
            if anchor_key != self._cb_anchor_key or self._cb_cooldown_until_mono is None:
                self._cb_anchor_key = anchor_key
                self._cb_cooldown_until_mono = time.monotonic() + float(cb["cooldown_remaining_s"])
            remaining = max(0, math.ceil(self._cb_cooldown_until_mono - time.monotonic()))
            self.circuit_cooldown_remaining_s = remaining
            self.circuit_state = "HALF-OPEN" if remaining <= 0 else "OPEN"
        else:
            self._cb_anchor_key = None
            self._cb_cooldown_until_mono = None
            self.circuit_cooldown_remaining_s = 0
            self.circuit_state = cb["state"]

    def _prune_latency_window(self) -> None:
        cutoff = time.monotonic() - self.ROLLING_WINDOW_S
        while self.latency_samples and self.latency_samples[0][0] < cutoff:
            self.latency_samples.popleft()

    def _apply_gate_update(self, gate_no: int, name: str, status: str, detail: str) -> None:
        self.igm.running = status == "RUNNING"
        for g in self.igm.gates:
            if g.gate_no == gate_no:
                g.status = status
                g.detail = detail
                break
        if status == "RUNNING":
            self.igm.banner = f"EVALUATING GATE {gate_no}: {name}"
            self.emit("⚙", "HARNESS", f"Gate {gate_no} ({name}) RUNNING — {detail}", "yellow")
        elif status == "PASSED":
            self.emit("✔", "HARNESS", f"Gate {gate_no} ({name}) PASSED — {detail}", "green")
        elif status == "FAILED":
            self.record_error("HARNESS", f"Gate {gate_no} ({name}) FAILED: {detail}", detail)

    def _apply_telemetry(self, payload: dict[str, Any]) -> None:
        kind = payload.get("kind")
        if kind == "tool_start":
            parent_id = str(payload.get("item_id") or "")
            sub_id = str(payload.get("sub_item_id") or parent_id)
            target = str(payload.get("target") or "")
            step = str(payload.get("step") or "")
            self.active_tool_id = sub_id
            self.active_step_label = step
            self.active_target = target
            self.activity_started_at = time.monotonic()
            for tid in {parent_id, sub_id}:
                if tid in self.tool_states:
                    st = self.tool_states[tid]
                    st.status = "EXECUTING"
                    st.step_label = step
                    st.target_endpoint = target
                    st.error_summary = ""
        elif kind == "health":
            now = time.monotonic()
            lat = max(0, int(payload.get("latency_ms", 0)))
            code = int(payload.get("status_code", 0))
            self.latency_samples.append((now, lat, code))
            if lat > 0:
                self.latency_history.append(lat)
            self.probes_total += 1
            if code == 0 or code >= 500:
                self.probes_err += 1
            else:
                self.probes_pass += 1
        elif kind == "tool_done":
            parent_id = str(payload.get("item_id") or "")
            sub_id = str(payload.get("sub_item_id") or parent_id)
            ok = bool(payload.get("ok"))
            timed_out = bool(payload.get("timed_out"))
            missing_img = bool(payload.get("missing_image"))
            fix_hint = str(payload.get("fix_hint") or "").strip()
            elapsed_ms = int(payload.get("elapsed_ms", 0))
            findings = int(payload.get("findings", 0))
            err = payload.get("error")
            target = str(payload.get("target") or "")
            if findings > 0:
                self.last_finding_ts = time.monotonic()
            for tid in {parent_id, sub_id}:
                if tid in self.tool_states:
                    st = self.tool_states[tid]
                    if missing_img:
                        st.status = "MISSING_IMAGE"
                    elif timed_out:
                        st.status = "TIMEOUT"
                    elif ok:
                        st.status = "COMPLETE"
                    else:
                        st.status = "ERROR"
                    st.elapsed_ms = elapsed_ms
                    st.findings_count = findings
                    st.target_endpoint = target
                    if missing_img:
                        st.error_summary = f"run: {fix_hint}" if fix_hint else "missing Docker image"
                    else:
                        st.error_summary = _summarize_error_line(str(err))[:96] if (not ok and err) else ""
            if missing_img:
                hint_txt = fix_hint or "docker pull <image>"
                self.emit("📦", "MISSING_IMAGE", f"{sub_id} — run: {hint_txt}", "amber")
            elif timed_out:
                summary = _summarize_error_line(str(err or f"{sub_id} timed out"))
                self.emit("⏱", "TIMEOUT", f"{sub_id} timed out ({elapsed_ms}ms, {findings} partial finding(s)): {summary}", "amber")
            elif not ok and err:
                self.record_error("SANDBOX", f"{sub_id} failed ({elapsed_ms}ms): {_summarize_error_line(str(err))}", str(err))
            if self.active_tool_id == sub_id:
                self.active_tool_id = None
                self.active_step_label = ""
                self.active_target = ""
                if not self.continuous_running and not self.igm.running:
                    self.activity_started_at = None

    # --- Authoritative backend disk loader ---

    def refresh_from_disk(self, *, seed_audit: bool = False) -> None:
        """Load authoritative real state from Frugal's Phase 1-3 backend files."""
        self.iem_ok, self.iem_intact, self.iem_total, self.iem_problems = check_iem_integrity_detailed()

        pol = scope.load_scope(self.ctx.scope_path)
        if not pol:
            self.target_display = "UNCONFIGURED"
            self.scope_status = "UNCONFIGURED"
            self.scope_reason = "No scope.json configured (fail-closed)."
            self.rps_cap = float(scope.DEFAULT_MAX_RPS)
            self.concurrency_cap = int(scope.DEFAULT_MAX_CONCURRENCY)
        else:
            self.rps_cap = float(pol.get("max_rps", scope.DEFAULT_MAX_RPS))
            self.concurrency_cap = int(pol.get("max_concurrency", scope.DEFAULT_MAX_CONCURRENCY))
            resolved = probe_loop.resolve_default_target(pol)
            if not resolved:
                self.target_display = "UNCONFIGURED"
                self.scope_status = "UNCONFIGURED"
                self.scope_reason = "scope.json has no allowlisted hosts or URLs."
            else:
                self.target_display = resolved
                allowed, reason = scope.validate_target(resolved, policy=pol, scope_path=self.ctx.scope_path)
                self.scope_status = "OK" if allowed else "OUT OF SCOPE"
                self.scope_reason = reason

        st = probe_loop.load_probe_state(self.ctx.probe_state_path)
        self._last_probe_state = st
        self.sweeps = int(st.get("pass_count", 0))
        self.cycle_no = self.sweeps
        self._refresh_cb_countdown()

        # Seed persisted real latencies from probe_state.json if our in-memory graph is still empty
        if not self.latency_history and st.get("recent_latencies"):
            for val in st["recent_latencies"][-120:]:
                if isinstance(val, (int, float)) and val > 0:
                    self.latency_history.append(int(val))

        # Seed real historical audit events from probe_state.json once (never fabricated)
        if seed_audit:
            for ev in (st.get("audit_events") or [])[-8:]:
                key = (str(ev.get("at", "")), str(ev.get("event", "")), str(ev.get("detail", "")))
                if key in self._seeded_audit_keys:
                    continue
                self._seeded_audit_keys.add(key)
                at_raw = key[0]
                hhmmss = at_raw[11:19] if len(at_raw) >= 19 else time.strftime("%H:%M:%S")
                etype = key[1]
                style = "red" if "trip" in etype or "block" in etype else ("green" if "complete" in etype else "dim")
                icon = "✖" if style == "red" else ("✔" if style == "green" else "ℹ")
                ev_obj = LogEvent(timestamp=hhmmss, icon=icon, tag=etype.upper(), message=key[2], style=style)
                self.events.append(ev_obj)
                self._pending_events.append(ev_obj)

        # Deduplicated incident ledger
        self.incidents = incident_ledger.query_incidents(ledger_path=self.ctx.ledger_path)

        # Live domain security_report.md path and timestamp
        try:
            from reporter import security_report  # noqa: E402

            if self.target_display and self.target_display != "UNCONFIGURED":
                rep_p = security_report.domain_report_path(self.target_display)
                self.last_report_path = str(rep_p)
                if rep_p.is_file():
                    self.last_report_updated = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rep_p.stat().st_mtime))
                else:
                    self.last_report_updated = "not generated yet"
            else:
                self.last_report_path = ""
                self.last_report_updated = ""
        except Exception:
            pass

        # Dynamic arsenal registry -> preserve live per-tool execution states
        self.arsenal_items = arsenal_registry.list_arsenal(
            default_dir=self.ctx.arsenal_default_dir,
            live_dir=self.ctx.arsenal_live_dir,
        )
        new_states: dict[str, SwarmToolState] = {}
        last_item_id = st.get("last_item_id")
        last_target = str(st.get("last_target") or "")
        for item in self.arsenal_items:
            aid = item["id"]
            existing = self.tool_states.get(aid)
            if existing is not None:
                existing.version = str(item.get("version") or "1.0.0")
                existing.source = str(item.get("source") or "default")
                new_states[aid] = existing
            else:
                init_status = "COMPLETE" if (last_item_id == aid and self.sweeps > 0) else "PENDING"
                new_states[aid] = SwarmToolState(
                    tool_id=aid,
                    kind=str(item.get("kind") or "profile"),
                    version=str(item.get("version") or "1.0.0"),
                    source=str(item.get("source") or "default"),
                    status=init_status,
                    step_label=str(item.get("angle_summary") or "")[:40],
                    target_endpoint=last_target if init_status == "COMPLETE" else "",
                )
        self.tool_states = new_states

        # Pending upgrade requests from candidates/
        self.upgrade_requests = []
        if self.ctx.candidates_dir.exists():
            for p in sorted(self.ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json")):
                try:
                    data = json.loads(p.read_text())
                    if isinstance(data, dict):
                        self.upgrade_requests.append(data)
                except (OSError, json.JSONDecodeError):
                    pass

        # Verdicts (newest by mtime first)
        verdict_files = (
            sorted(self.ctx.verdicts_dir.glob("VERDICT-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
            if self.ctx.verdicts_dir.exists()
            else []
        )
        self.verdict_ids = [p.stem for p in verdict_files]

        # Sync IGM pipeline state from real files (unless a live eval is actively running)
        if not self.igm.running:
            self._sync_igm_from_disk(verdict_files)

        # Latest deployment entry from deploy_actor/version_ledger.jsonl
        self.last_deploy = None
        if self.ctx.deploy_ledger_path.exists():
            try:
                lines = [ln.strip() for ln in self.ctx.deploy_ledger_path.read_text().splitlines() if ln.strip()]
                if lines:
                    self.last_deploy = json.loads(lines[-1])
            except (OSError, json.JSONDecodeError):
                self.last_deploy = None

        # Orchestrator job summary from orchestrator/state.json
        self.orch_jobs_summary = "No orchestrator jobs"
        if self.ctx.orchestrator_state_path.exists():
            try:
                ost = json.loads(self.ctx.orchestrator_state_path.read_text())
                jobs = ost.get("jobs") or {}
                if jobs:
                    by_st: dict[str, int] = {}
                    for j in jobs.values():
                        js = str(j.get("status", "unknown"))
                        by_st[js] = by_st.get(js, 0) + 1
                    self.orch_jobs_summary = ", ".join(f"{k}:{v}" for k, v in sorted(by_st.items()))
            except (OSError, json.JSONDecodeError):
                pass

    def _sync_igm_from_disk(self, verdict_files: list[Path]) -> None:
        verdict = self.ctx.selected_verdict
        if verdict is None:
            # Prefer the most recent upgrade-harness verdict (one with candidate_kind)
            for vp in verdict_files[:15]:
                try:
                    data = json.loads(vp.read_text())
                    if data.get("candidate_kind"):
                        verdict = data
                        break
                except (OSError, json.JSONDecodeError):
                    continue

        if self.upgrade_requests:
            req = self.upgrade_requests[0]
            self.igm.request_id = str(req.get("request_id") or "")
            self.igm.friction_type = str(req.get("friction_type") or "")
            self.igm.target_arsenal_id = str(req.get("arsenal_item_id") or "")
        else:
            self.igm.request_id = ""
            self.igm.friction_type = ""
            self.igm.target_arsenal_id = ""

        if verdict:
            by_id = {g.get("test_id"): g for g in verdict.get("benchmark_results", [])}
            mapping = [
                (1, "GATE-1-STATIC-SAFETY", "POLICY (UPG-SAFETY-001)"),
                (2, "GATE-2-SCOPE-ALLOWLIST", "SCOPE / TEST HARNESS"),
                (3, "GATE-3-BLAST-RADIUS-LIVENESS", "SANDBOX / REGRESSION"),
                (4, "GATE-4-SIGNAL-QUALITY", "SIGNAL / PERFORMANCE"),
            ]
            self.igm.gates = []
            for no, gid, label in mapping:
                g = by_id.get(gid)
                if g is None:
                    st_str, detail = "PENDING", "Not yet evaluated"
                else:
                    st_str = "PASSED" if g.get("pass") else "FAILED"
                    detail = str(g.get("evidence_ref") or "")
                    exec_ms = (g.get("metrics") or {}).get("exec_time_ms")
                    if exec_ms is not None and exec_ms > 0:
                        detail = f"{detail} ({exec_ms}ms)"
                self.igm.gates.append(IgmGateState(no, gid, label, st_str, detail))
            self.igm.candidate_id = str(verdict.get("candidate_id") or "")
            self.igm.verdict_id = str(verdict.get("verdict_id") or "")
            self.igm.verdict_status = str(verdict.get("verdict") or "")
            if self.igm.verdict_status == "approved_for_human_review":
                self.igm.banner = f"VERDICT READY: {self.igm.verdict_id} — awaiting /approve (ADR-005)"
            else:
                reason = verdict.get("rejection_reason") or self.igm.verdict_status
                self.igm.banner = f"VERDICT REJECTED: {self.igm.verdict_id} ({reason})"
        else:
            self.igm.candidate_id = ""
            self.igm.verdict_id = ""
            self.igm.verdict_status = ""
            self.igm.gates = [
                IgmGateState(1, "GATE-1-STATIC-SAFETY", "POLICY (UPG-SAFETY-001)", "PENDING", "Awaiting evaluation"),
                IgmGateState(2, "GATE-2-SCOPE-ALLOWLIST", "SCOPE / TEST HARNESS", "PENDING", "Awaiting evaluation"),
                IgmGateState(3, "GATE-3-BLAST-RADIUS-LIVENESS", "SANDBOX / REGRESSION", "PENDING", "Awaiting evaluation"),
                IgmGateState(4, "GATE-4-SIGNAL-QUALITY", "SIGNAL / PERFORMANCE", "PENDING", "Awaiting evaluation"),
            ]
            if self.igm.request_id:
                self.igm.banner = f"PENDING UPGRADE: press 'u' to evaluate {self.igm.request_id}"
            else:
                self.igm.banner = "IDLE — No pending upgrade request"

    def _emit_startup_summary(self) -> None:
        if self.scope_status != "OK":
            self.emit("✖", "SCOPE", f"{self.scope_status}: {self.scope_reason} Use `/target <url>`.", "red")
        else:
            open_n = sum(1 for i in self.incidents if str(i.get("status", "open")).lower() == "open")
            self.emit(
                "ℹ",
                "READY",
                f"Target {self.target_display} · {open_n} open finding(s) · press 's' to scan, 'v' to verify.",
                "cyan",
            )
        if not self.iem_ok:
            self.record_error("IEM", f"Protected benchmark integrity check FAILED ({len(self.iem_problems)} problem(s))", "\n".join(self.iem_problems))

    def ingest_probe_outcome(self, outcome: dict[str, Any]) -> None:
        """Fallback ingestion when a custom/test executor bypasses `on_telemetry`."""
        res = outcome.get("result") or {}
        item_id = str(res.get("item_id") or (outcome.get("state") or {}).get("last_item_id") or "")
        target = str(res.get("target") or (outcome.get("state") or {}).get("last_target") or "")
        health = res.get("health_events") or []
        now = time.monotonic()

        # If `on_telemetry` didn't already capture these health samples (e.g. injected executor), record them now
        if health and (not self.latency_samples or (now - self.latency_samples[-1][0]) > 0.05):
            for hev in health:
                lat = max(0, int(hev.get("latency_ms", 0)))
                code = int(hev.get("status_code", 200))
                self.latency_samples.append((now, lat, code))
                if lat > 0:
                    self.latency_history.append(lat)
                self.probes_total += 1
                if code == 0 or code >= 500:
                    self.probes_err += 1
                else:
                    self.probes_pass += 1

        if item_id and item_id in self.tool_states:
            st = self.tool_states[item_id]
            if st.status in ("PENDING", "EXECUTING"):
                ok = bool(outcome.get("ok")) and not res.get("blocked") and not res.get("error")
                st.status = "COMPLETE" if ok else "ERROR"
                st.target_endpoint = target
                if res.get("error"):
                    st.error_summary = " ".join(str(res["error"]).splitlines()).strip()[:96]
                inc_sum = res.get("incidents") or {}
                st.findings_count = len(inc_sum.get("created") or []) + len(inc_sum.get("reopened") or [])

        if res.get("error") and not res.get("blocked"):
            # Ensure error is surfaced even if executor didn't emit on_telemetry
            err_str = str(res["error"])
            if not any(err_str[:60] in e["detail"] for e in list(self.error_details.values())[-3:]):
                self.record_error("PROBE", f"{item_id or 'probe'} error: {err_str.splitlines()[0]}", err_str)

        self.refresh_from_disk()

    # --- Computed real metrics ---

    def rolling_latencies(self) -> list[int]:
        self._prune_latency_window()
        return [lat for _ts, lat, _code in self.latency_samples]

    def graph_latencies(self) -> list[int]:
        """Persisted real latency series for the Braille oscilloscope (never cleared on idle/CB trip)."""
        return list(self.latency_history)

    def avg_latency_ms(self) -> int | None:
        lats = self.graph_latencies()
        if not lats:
            return None
        return int(sum(lats) / len(lats))

    def measured_rps(self) -> float:
        self._prune_latency_window()
        if not self.latency_samples:
            return 0.0
        now = time.monotonic()
        recent_10s = [s for s in self.latency_samples if s[0] >= now - 10.0]
        if recent_10s:
            span = max(1.0, min(10.0, now - recent_10s[0][0] + 0.5))
            return round(len(recent_10s) / span, 2)
        return round(len(self.latency_samples) / self.ROLLING_WINDOW_S, 2)

    def probes_in_60s(self) -> int:
        self._prune_latency_window()
        return len(self.latency_samples)

    def health_pct(self) -> int | None:
        """Execution health computed from real probe pass ratio and sandbox runtime health.

        Decoupled from circuit breaker pause state: a latency-triggered CB trip with
        high probe pass rate reflects degraded latency (e.g. 85%) rather than 0%.
        """
        if self.sandbox_ok is False:
            return 0
        if self.probes_total > 0:
            base = max(0, min(100, round((self.probes_pass / self.probes_total) * 100)))
        elif self.sandbox_ok is True:
            base = 100
        else:
            return None

        if self.circuit_state == "PAUSED" or self.circuit_manual_resume:
            return max(40, base - 25) if self.circuit_trip_kind == "latency" else min(base, 25)
        if self.circuit_state == "OPEN":
            if self.circuit_trip_kind == "latency":
                return max(50, base - 15)
            if self.circuit_trip_kind == "unreachable":
                return min(base, 25)
            return max(20, base - 35)
        if self.circuit_state == "HALF-OPEN":
            return max(60, base - 10)
        return base

    def running_tool_count(self) -> tuple[int, int]:
        running = sum(1 for st in self.tool_states.values() if st.status == "EXECUTING")
        return running, len(self.tool_states)

    def status_widget_state(self) -> tuple[str, str, str, int]:
        """Return `(phase_label, detail_line, accent_tone, elapsed_s)` for the Claude-style status widget."""
        elapsed_s = int(max(0.0, time.monotonic() - self.activity_started_at)) if self.activity_started_at else 0
        if self.circuit_state == "PAUSED" or self.circuit_manual_resume:
            return (
                "PAUSED (MANUAL RESUME)",
                f"retries {self.circuit_retry_count}/{self.circuit_max_retries} failed • press 'o' or /cb reset",
                "alert",
                elapsed_s,
            )
        if self.circuit_state == "OPEN":
            kind_lbl = (self.circuit_trip_kind or "fault").upper()
            cd = self.circuit_cooldown_remaining_s
            detail = f"retry in {cd}s ({self.circuit_retry_count}/{self.circuit_max_retries}) • {self.circuit_reason}"
            tone = "igm" if self.circuit_trip_kind == "latency" else "alert"
            return f"CB PAUSED ({kind_lbl})", detail, tone, elapsed_s
        if self.circuit_state == "HALF-OPEN" and not self.active_tool_id:
            return "CB HALF-OPEN", "running single recovery probe", "igm", elapsed_s
        if self.scan_running:
            ep = self.active_target or self.target_display
            return "SCANNING", f"{elapsed_s}s • verifying {ep}", "probe", elapsed_s
        if self.verify_running:
            ep = self.active_step_label or self.target_display
            return "VERIFYING", f"{elapsed_s}s • {ep}", "probe", elapsed_s
        if self.scope_status != "OK":
            return "SCOPE HALTED", self.scope_reason, "alert", elapsed_s
        if self.igm.running or self.ctx.phase in ("igm", "iem"):
            target = self.igm.request_id or self.igm.candidate_id or "upgrade"
            return "IGM EVALUATING", f"{elapsed_s}s • {target}", "igm", elapsed_s
        if self.ctx.phase == "cycle":
            return "AUTO CYCLE", f"{elapsed_s}s • orchestrator/run_cycle.py", "probe", elapsed_s
        if self.active_tool_id:
            ep = self.active_target or self.target_display
            return "SWARM PROBING", f"{elapsed_s}s • {self.active_tool_id} -> {ep}", "probe", elapsed_s
        if self.last_finding_ts and (time.monotonic() - self.last_finding_ts) < 5.0:
            return "VERIFYING INCIDENT", f"ledger updated • {len(self.incidents)} total", "igm", elapsed_s
        if self.continuous_running:
            return "AUTO LOOP", f"{elapsed_s}s • watching {self.target_display}", "probe", elapsed_s
        return "IDLE", "awaiting probe cycle ('o' once, 'p' auto)", "idle", 0

    def lifecycle_phrase(self) -> tuple[str, str]:
        """Compatibility helper returning (tag, phrase) from `status_widget_state`."""
        phase, detail, _tone, _elapsed = self.status_widget_state()
        return f"[ {phase} ]", detail

    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "open": 0, "mitigated": 0}
        for inc in self.incidents:
            sev = str(inc.get("severity", "info")).lower()
            st = str(inc.get("status", "open")).lower()
            if st == "mitigated":
                counts["mitigated"] += 1
            else:
                counts["open"] += 1
                if sev in counts:
                    counts[sev] += 1
        return counts

    def autocomplete_ids(self) -> list[str]:
        return (
            [r["request_id"] for r in self.upgrade_requests if r.get("request_id")]
            + [a["id"] for a in self.arsenal_items if a.get("id")]
            + list(self.verdict_ids[:20])
            + [i["incident_id"] for i in self.incidents if i.get("incident_id")]
        )

    def format_incident_for_clipboard(self, incident: dict[str, Any]) -> str:
        ev = incident.get("evidence") or {}
        snippet = ev.get("snippet", "") if isinstance(ev, dict) else str(ev)
        lines = [
            f"Incident: {incident.get('incident_id')} [{str(incident.get('severity', '')).upper()}] ({incident.get('status', 'open')})",
            f"Title   : {incident.get('title', '')}",
            f"Target  : {incident.get('location') or incident.get('target', '')}",
            f"Tool    : {incident.get('tool_id', '')} | Occurrences: {incident.get('occurrence_count', 1)}",
            f"Seen    : first={incident.get('first_seen', '-')} last={incident.get('last_seen', '-')}",
        ]
        if snippet:
            lines.append(f"Evidence: {snippet}")
        if incident.get("remediation"):
            lines.append(f"Fix     : {incident['remediation']}")
        return "\n".join(lines)

    def format_diagnostics_bundle(self, last_n_events: int = 25) -> str:
        """Plain-text diagnostics snapshot (errors + last N event log lines) for clipboard."""
        lines = [
            f"=== FRUGAL V1.4 DIAGNOSTICS ({time.strftime('%Y-%m-%d %H:%M:%S')}) ===",
            f"Target: {self.target_display} ({self.scope_status}) | CB: {self.circuit_state} | Sweeps: #{self.sweeps} | Incidents: {len(self.incidents)}",
            "",
        ]
        if self.error_details:
            lines.append(f"--- Active Errors ({len(self.error_details)}) ---")
            for err in list(self.error_details.values())[-5:]:
                lines.append(f"[{err['id']} {err['timestamp']} {err['tag']}] {err['summary']}")
                lines.append(err["detail"])
                lines.append("")
        lines.append(f"--- Last {last_n_events} Event Stream Lines ---")
        for ev in list(self.events)[-last_n_events:]:
            lines.append(f"[{ev.timestamp}] {ev.icon} [{ev.tag}] {ev.message}")
        return "\n".join(lines)
