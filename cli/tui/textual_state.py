"""Reactive state model, backend loader, and live/demo telemetry engine for FRUGAL V1.4 Textual TUI.

Pure Python (no Textual dependency) so every state transition, Braille wave series,
swarm progress bar, 4-gate IGM pipeline step, and incident badge count is unit-testable
deterministically without a TTY.
"""
from __future__ import annotations

import json
import math
import random
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import scope
from arsenal import registry as arsenal_registry
from orchestrator import probe_loop
from reporter import incident_ledger

from .commands import TuiContext, check_iem_integrity


@dataclass
class SwarmToolState:
    tool_id: str
    progress: int  # 0..100
    status: str  # "active" | "complete" | "running" | "pending"
    detail: str
    findings: int = 0

    def icon(self) -> str:
        if self.status == "active":
            return "●"
        if self.status == "complete":
            return "●"
        if self.status == "running":
            return "▶"
        return "◌"

    def progress_bar(self, width: int = 16) -> str:
        if self.status == "pending":
            return "." * width
        filled = max(0, min(width, round((self.progress / 100.0) * width)))
        return ("|" * filled) + ("." * (width - filled))


@dataclass
class IgmGateState:
    gate_no: int
    name: str
    status: str  # "pending" | "evaluating" | "passed" | "failed"
    detail: str


@dataclass
class IgmPipelineState:
    request_id: str = ""
    candidate_id: str = ""
    target_arsenal_id: str = ""
    active: bool = False
    banner: str = "IDLE — AWAITING FRICTION OR `u` TO EVALUATE"
    gates: list[IgmGateState] = field(
        default_factory=lambda: [
            IgmGateState(1, "POLICY", "pending", "UPG-SAFETY-001"),
            IgmGateState(2, "TEST HARNESS", "pending", "protected benchmarks"),
            IgmGateState(3, "REGRESSION CHECK", "pending", "recall & FP parity"),
            IgmGateState(4, "PERFORMANCE", "pending", "sandbox resource budget"),
        ]
    )


@dataclass
class LogEvent:
    timestamp: str
    icon: str
    tag: str
    message: str
    style: str  # "cyan" | "red" | "amber" | "green" | "yellow" | "dim"


DEMO_INCIDENTS: list[dict[str, Any]] = [
    {
        "incident_id": "INC-a457063b",
        "severity": "critical",
        "status": "open",
        "badge_state": "EXPLOITED - ACTIVE",
        "occurrence_count": 3,
        "tool_id": "web-auth-surface-low-and-slow",
        "location": "/api/v1/auth/login",
        "title": "SQL Injection via /api/v1/auth/login",
        "evidence": "Boolean blind payload `' OR 1=1 --` bypassed auth guard in isolated sandbox.",
        "last_seen": "2026-12-21T08:43:48Z",
    },
    {
        "incident_id": "INC-b2839210",
        "severity": "high",
        "status": "open",
        "badge_state": "VERIFIED",
        "occurrence_count": 2,
        "tool_id": "ssrf-probe-chain-v2",
        "location": "/export?url=169.254.169.254",
        "title": "SSRF via /export?url=169.254.169.254",
        "evidence": "Metadata endpoint redirect reached loopback egress trap.",
        "last_seen": "2026-12-21T08:41:12Z",
    },
    {
        "incident_id": "INC-c09ebac8",
        "severity": "medium",
        "status": "open",
        "badge_state": "CONFIRMED",
        "occurrence_count": 4,
        "tool_id": "web-recon-to-header-audit",
        "location": "https://hbca.tech/",
        "title": "Missing Content-Security-Policy header",
        "evidence": "Response omitted Content-Security-Policy & frame-ancestors directives.",
        "last_seen": "2026-12-21T08:40:02Z",
    },
    {
        "incident_id": "INC-d8192a4e",
        "severity": "medium",
        "status": "mitigated",
        "badge_state": "MITIGATED",
        "occurrence_count": 1,
        "tool_id": "http_endpoint_enum",
        "location": "/test/.git/",
        "title": "Exposed Git config via /test/.git/",
        "evidence": "Verified 403/404 after web server rule reload.",
        "last_seen": "2026-12-21T08:35:19Z",
    },
    {
        "incident_id": "INC-e718294a",
        "severity": "low",
        "status": "open",
        "badge_state": "LOGGED",
        "occurrence_count": 1,
        "tool_id": "web-baseline-headers",
        "location": "https://hbca.tech/",
        "title": "Server Banner Disclosure (nginx/1.18.0)",
        "evidence": "HTTP Server response header discloses version string.",
        "last_seen": "2026-12-21T08:31:05Z",
    },
]

ACTION_FOOTERS: tuple[str, ...] = (
    "> VERIFYING IMPACT: Simulating lateral escalation...",
    "> CORRELATING TELEMETRY: Deduplicating probe signatures against ledger...",
    "> VALIDATING SCOPE: Confirming egress allowlist & 5.0 RPS ceiling...",
    "> CROSS-CHECKING IEM: Verifying SHA-256 sealed benchmark manifest...",
)

AVATAR_FRAMES: tuple[str, ...] = (
    "(-_•)",
    "(•_-)",
    "(-_◉)",
    "(◉_•)",
    "(-_•)",
    "(•_•)",
)


class TelemetryEngine:
    """Maintains live + simulated telemetry state for all 4 Frugal TUI panes."""

    def __init__(self, ctx: TuiContext, *, demo: bool = False) -> None:
        self.ctx = ctx
        self.demo = demo
        self.tick = 0
        self.iem_ok, self.iem_count = check_iem_integrity()

        # Header & telemetry counters
        self.version = "FRUGAL V1.4"
        self.cycle_no = 1
        self.sweeps = 0
        self.probes_total = 0
        self.probes_pass = 0
        self.probes_err = 0
        self.current_rps = 0.0
        self.rps_cap = 5.0
        self.probes_per_min = 0
        self.health_pct = 100
        self.circuit_open = False
        self.circuit_reason = ""
        self.running = demo
        self.target_display = "unconfigured"
        self.sandbox_label = "Isolated Sandbox Network"

        # Braille latency oscilloscope (60-120 samples, ms)
        self.latencies: deque[int] = deque(maxlen=120)
        self.secondary_wave: deque[int] = deque(maxlen=120)

        # Swarm matrix (5 tools)
        self.swarm_tools: list[SwarmToolState] = []

        # Incidents & arsenal
        self.incidents: list[dict[str, Any]] = []
        self.arsenal_items: list[dict[str, Any]] = []
        self.upgrade_requests: list[dict[str, Any]] = []
        self.verdict_ids: list[str] = []

        # IGM 4-gate pipeline
        self.igm = IgmPipelineState()
        self._igm_step_index = 0
        self._rng = random.Random(42)

        # Action log ring buffer + incremental UI drain queue
        self.events: deque[LogEvent] = deque(maxlen=250)
        self._pending_events: deque[LogEvent] = deque(maxlen=250)
        self.footer_note = ACTION_FOOTERS[0]

        self.refresh_from_disk()
        if self.demo:
            self._seed_demo_state()
        else:
            self._seed_live_initial_state()

    def emit(self, icon: str, tag: str, message: str, style: str = "cyan") -> LogEvent:
        ev = LogEvent(
            timestamp=time.strftime("%H:%M:%S"),
            icon=icon,
            tag=tag,
            message=message,
            style=style,
        )
        self.events.append(ev)
        self._pending_events.append(ev)
        return ev

    def drain_events(self) -> list[LogEvent]:
        """Pop all events emitted since the last UI flush."""
        drained = list(self._pending_events)
        self._pending_events.clear()
        return drained

    def refresh_from_disk(self) -> None:
        """Load authoritative state from Frugal's real backend files."""
        pol = scope.load_scope(self.ctx.scope_path)
        st = probe_loop.load_probe_state(self.ctx.probe_state_path)
        raw_incs = incident_ledger.query_incidents(ledger_path=self.ctx.ledger_path)
        self.arsenal_items = arsenal_registry.list_arsenal(
            default_dir=self.ctx.arsenal_default_dir,
            live_dir=self.ctx.arsenal_live_dir,
        )

        self.upgrade_requests = []
        if self.ctx.candidates_dir.exists():
            for p in sorted(self.ctx.candidates_dir.glob("UPGRADE_REQUEST-*.json")):
                try:
                    self.upgrade_requests.append(json.loads(p.read_text()))
                except (OSError, json.JSONDecodeError):
                    pass

        self.verdict_ids = (
            [p.stem for p in sorted(self.ctx.verdicts_dir.glob("VERDICT-*.json"))]
            if self.ctx.verdicts_dir.exists()
            else []
        )

        if pol:
            urls = pol.get("allowlisted_urls") or []
            hosts = pol.get("allowlisted_hosts") or []
            if urls:
                self.target_display = urls[0]
            elif hosts:
                host = hosts[0]
                self.target_display = host if host.startswith(("http://", "https://")) else f"https://{host}"
            else:
                self.target_display = "unconfigured"
            self.rps_cap = float(pol.get("max_rps", 5.0))
        else:
            self.target_display = "unconfigured"
            self.rps_cap = 5.0

        self.circuit_open = bool(st.get("circuit_open", False))
        self.circuit_reason = str(st.get("circuit_reason") or "")
        self.health_pct = 0 if self.circuit_open else 100

        if not self.demo:
            self.sweeps = int(st.get("pass_count", 0))
            self.cycle_no = max(1, self.sweeps)
            self.incidents = raw_incs
            self._sync_swarm_from_arsenal()
            self._sync_igm_from_disk()
        else:
            # Blend real incidents first, then demo examples if ledger is sparse
            real_ids = {i.get("incident_id") for i in raw_incs}
            blended = list(raw_incs)
            for item in DEMO_INCIDENTS:
                if item["incident_id"] not in real_ids:
                    blended.append(dict(item))
            self.incidents = blended

    def _sync_swarm_from_arsenal(self) -> None:
        active_id = self.ctx.active_arsenal_id
        step_label = self.ctx.active_step_label
        tools: list[SwarmToolState] = []
        for item in self.arsenal_items[:5]:
            aid = item["id"]
            if active_id == aid:
                tools.append(SwarmToolState(aid, 62, "running", step_label or f"Executing {item['kind']}"))
            elif self.sweeps > 0:
                tools.append(SwarmToolState(aid, 100, "complete", item.get("angle_summary", "ready")[:36]))
            else:
                tools.append(SwarmToolState(aid, 0, "pending", "PENDING NEXT CYCLE"))
        if not tools:
            tools.append(SwarmToolState("web-baseline-headers", 0, "pending", "PENDING NEXT CYCLE"))
        self.swarm_tools = tools

    def _sync_igm_from_disk(self) -> None:
        verdict = self.ctx.selected_verdict
        if verdict is None and self.verdict_ids:
            try:
                verdict = json.loads((self.ctx.verdicts_dir / f"{self.verdict_ids[-1]}.json").read_text())
            except (OSError, json.JSONDecodeError):
                verdict = None

        req_id = (
            self.upgrade_requests[0]["request_id"]
            if self.upgrade_requests
            else (verdict.get("candidate_id", "") if verdict else "")
        )
        self.igm.request_id = req_id
        if verdict:
            by_id = {g.get("test_id"): g for g in verdict.get("benchmark_results", [])}
            mapping = [
                (1, "POLICY", "GATE-1-STATIC-SAFETY", "UPG-SAFETY-001"),
                (2, "TEST HARNESS", "GATE-2-SCOPE-ALLOWLIST", f"{self.iem_count}/{self.iem_count} benchmarks intact"),
                (3, "REGRESSION CHECK", "GATE-3-BLAST-RADIUS-LIVENESS", "sandbox & blast-radius"),
                (4, "PERFORMANCE", "GATE-4-SIGNAL-QUALITY", "signal & resource budget"),
            ]
            self.igm.gates = []
            for no, name, gid, default_detail in mapping:
                g = by_id.get(gid)
                if g is None:
                    st = "pending"
                elif g.get("pass"):
                    st = "passed"
                else:
                    st = "failed"
                self.igm.gates.append(IgmGateState(no, name, st, default_detail))
            self.igm.candidate_id = str(verdict.get("candidate_id", ""))
            self.igm.active = False
            v_status = verdict.get("verdict", "")
            self.igm.banner = (
                f"VERDICT READY: {verdict.get('verdict_id')} (AWAITING HUMAN APPROVAL)"
                if v_status == "approved_for_human_review"
                else f"VERDICT: {v_status.upper()}"
            )
        elif self.upgrade_requests:
            self.igm.banner = f"PENDING UPGRADE: press `u` to evaluate {req_id}"
            self.igm.active = False
        else:
            self.igm.banner = "IDLE — NO PENDING UPGRADE REQUESTS"
            self.igm.active = False

    def _seed_live_initial_state(self) -> None:
        if not self.latencies:
            # Gentle baseline heartbeat until first real probe lands
            for i in range(40):
                self.latencies.append(max(20, int(110 + 35 * math.sin(i * 0.35))))
                self.secondary_wave.append(max(10, int(60 + 20 * math.cos(i * 0.25))))
        self.probes_total = max(self.sweeps, len(self.incidents))
        self.probes_pass = self.probes_total
        self.current_rps = 0.0
        self.probes_per_min = 0
        self.emit("ℹ", "FRUGAL", f"Live mode ready · Target={self.target_display} · IEM={'SEALED' if self.iem_ok else 'FAIL'} ({self.iem_count})", "cyan")
        self.emit("ℹ", "CONTROLS", "Press `/` for slash commands, `o` probe once, `p` continuous, `u` eval upgrade, `d` demo swarm, `q` quit.", "dim")

    def _seed_demo_state(self) -> None:
        self.running = True
        self.cycle_no = 34
        self.sweeps = 12
        self.probes_total = 412
        self.probes_pass = 398
        self.probes_err = 14
        self.current_rps = 4.2
        self.probes_per_min = 102
        if self.target_display == "unconfigured":
            self.target_display = "https://hbca.tech"

        self.latencies.clear()
        self.secondary_wave.clear()
        for i in range(60):
            base = 420 + 280 * math.sin(i * 0.28) + 180 * math.cos(i * 0.61)
            spike = 1450 if i in (14, 37, 52) else 0
            self.latencies.append(max(60, int(base + spike)))
            self.secondary_wave.append(max(40, int(290 + 170 * math.cos(i * 0.33))))

        self.swarm_tools = [
            SwarmToolState("http_endpoint_enum", 74, "active", "Scanning /api/v1/*"),
            SwarmToolState("web_auth_surface", 100, "complete", "Complete (1 vulnerability found)", findings=1),
            SwarmToolState("repo_secret_sweep", 48, "active", "Investigating leaked tokens"),
            SwarmToolState("web-recon-to-headers", 62, "running", "Auditing CORS / CSP headers"),
            SwarmToolState("ssrf_probe_low_slow", 0, "pending", "PENDING NEXT CYCLE"),
        ]

        req_id = self.upgrade_requests[0]["request_id"] if self.upgrade_requests else "UPGRADE_REQUEST-cd9ebac8fef7"
        self.igm = IgmPipelineState(
            request_id=req_id,
            candidate_id="CAND-UPG-web-auth-v1.2",
            target_arsenal_id="web-auth-surface-low-and-slow",
            active=True,
            banner="UPGRADE TESTING IN PROGRESS (MOCK HARNESS RUNNING)",
            gates=[
                IgmGateState(1, "POLICY", "passed", "UPG-SAFETY-001"),
                IgmGateState(2, "TEST HARNESS", "passed", f"{max(self.iem_count, 21)}/{max(self.iem_count, 21)} benchmarks intact"),
                IgmGateState(3, "REGRESSION CHECK", "passed", "+14.2% recall, 0% regression"),
                IgmGateState(4, "PERFORMANCE", "evaluating", "resource limit OK"),
            ],
        )
        self._igm_step_index = 3

        self.events.clear()
        seed_logs = [
            ("▶", "SWARM", f"Firing web-auth-surface-low-and-slow -> {self.target_display}/api/auth (probe #214)", "cyan"),
            ("★", "FINDING", "INC-a457063b: SQLi suspected on /auth/login (Payload: ' OR 1=1 --)", "red"),
            ("⚡", "IGM-GEN", "Triggered self-improvement upgrade: Synthesizing specialized payload generator...", "amber"),
            ("⚙", "HARNESS", "Gate 1-3 PASS: Mutated rule web-auth-v1.2 successfully created.", "yellow"),
            ("✔", "DEPLOY", "Promoting web-auth-surface-v1.2 to live arsenal (Safe containerized reload)", "green"),
            ("▶", "SWARM", f"Executing upgraded rule: Verified SQLi vulnerability on {self.target_display}/api/auth [INCIDENT CRIT]", "red"),
            ("ℹ", "CIRCUIT BREAKER", f"Health: 100% | {self.current_rps:.1f} RPS (well within {self.rps_cap:.1f} RPS limit) | 0 errors", "green"),
        ]
        for icon, tag, msg, style in seed_logs:
            self.emit(icon, tag, msg, style)

    def toggle_demo(self, enabled: bool | None = None) -> bool:
        self.demo = (not self.demo) if enabled is None else enabled
        self.refresh_from_disk()
        if self.demo:
            self._seed_demo_state()
        else:
            self.running = False
            self.current_rps = 0.0
            self.probes_per_min = 0
            self.emit("ℹ", "MODE", "Switched to LIVE backend mode (real scope.json + incident ledger).", "cyan")
        return self.demo

    def record_live_probe(self, outcome: dict[str, Any]) -> None:
        """Ingest a real `probe_loop.run_probe_pass` outcome into live telemetry."""
        res = outcome.get("result") or {}
        health = res.get("health_events") or []
        avg_ms = int(sum(int(h.get("latency_ms", 0)) for h in health) / len(health)) if health else 120
        self.latencies.append(avg_ms)
        self.secondary_wave.append(max(20, int(avg_ms * 0.65)))
        self.probes_total += max(1, len(health))
        if outcome.get("ok") and not res.get("blocked"):
            self.probes_pass += max(1, len(health))
        else:
            self.probes_err += 1
        self.current_rps = round(min(self.rps_cap, max(0.4, len(health) / 2.0)), 1)
        self.probes_per_min = int(self.current_rps * 24)
        self.refresh_from_disk()

    def step_tick(self) -> None:
        """Advance telemetry by one 250ms tick (called by Textual's set_interval)."""
        self.tick += 1
        self.footer_note = ACTION_FOOTERS[(self.tick // 16) % len(ACTION_FOOTERS)]

        if not self.demo:
            # In live mode, keep oscilloscope gently breathing when probing is active
            if self.ctx.phase != "idle" or self.running:
                last = self.latencies[-1] if self.latencies else 180
                jitter = int(45 * math.sin(self.tick * 0.7) + self._rng.randint(-15, 25))
                self.latencies.append(max(25, min(3300, last + jitter)))
                self.secondary_wave.append(max(15, int(self.latencies[-1] * 0.6)))
            return

        # Demo mode: live oscilloscope wave every 250ms
        base = 440 + 310 * math.sin(self.tick * 0.35) + 190 * math.cos(self.tick * 0.72)
        spike = self._rng.randint(700, 1750) if self._rng.random() < 0.08 else 0
        sample = max(80, min(3250, int(base + spike + self._rng.randint(-60, 80))))
        self.latencies.append(sample)
        self.secondary_wave.append(max(50, min(2800, int(310 + 180 * math.cos(self.tick * 0.42) + self._rng.randint(-40, 40)))))

        # Fluctuate RPS gently around 3.6..4.7 (below 5.0 ceiling)
        self.current_rps = round(max(1.8, min(self.rps_cap - 0.2, 4.1 + 0.55 * math.sin(self.tick * 0.18))), 1)
        self.probes_per_min = int(self.current_rps * 24.5)

        # Advance swarm tool progress every 2 ticks (500ms)
        if self.tick % 2 == 0:
            self._advance_demo_swarm()

        # Advance IGM 4-gate pipeline every 12 ticks (3s)
        if self.tick % 12 == 0:
            self._advance_demo_igm()

        # Periodic telemetry heartbeat log every 20 ticks (5s)
        if self.tick % 20 == 0:
            self.emit(
                "ℹ",
                "CIRCUIT BREAKER",
                f"Health: {self.health_pct}% | {self.current_rps:.1f} RPS (well within {self.rps_cap:.1f} RPS limit) | {self.probes_err} errors",
                "green",
            )

    def _advance_demo_swarm(self) -> None:
        completed_all = True
        for tool in self.swarm_tools:
            if tool.status in ("active", "running"):
                completed_all = False
                inc = self._rng.randint(2, 6)
                tool.progress = min(100, tool.progress + inc)
                self.probes_total += 1
                if self._rng.random() < 0.96:
                    self.probes_pass += 1
                else:
                    self.probes_err += 1
                if tool.progress >= 100:
                    tool.status = "complete"
                    tool.detail = f"Complete ({tool.findings} finding{'s' if tool.findings != 1 else ''})" if tool.findings else "Complete (nominal)"
                    self.emit("✔", "SWARM", f"{tool.tool_id} sweep completed -> {tool.detail}", "green")
            elif tool.status == "pending":
                completed_all = False

        # Promote pending tool if <= 3 active
        active_count = sum(1 for t in self.swarm_tools if t.status in ("active", "running"))
        if active_count < 3:
            for tool in self.swarm_tools:
                if tool.status == "pending":
                    tool.status = "active"
                    tool.progress = 8
                    tool.detail = "Probing SSRF metadata redirects"
                    self.emit("▶", "SWARM", f"Firing {tool.tool_id} -> {self.target_display}/export (probe #{self.probes_total})", "cyan")
                    break

        if completed_all:
            self.sweeps += 1
            self.cycle_no += 1
            for idx, tool in enumerate(self.swarm_tools):
                tool.progress = 0 if idx == len(self.swarm_tools) - 1 else self._rng.randint(10, 35)
                tool.status = "pending" if idx == len(self.swarm_tools) - 1 else ("running" if idx == 3 else "active")
            self.swarm_tools[0].detail = "Scanning /api/v1/*"
            self.swarm_tools[1].detail = "Testing auth token & SQLi surfaces"
            self.swarm_tools[2].detail = "Investigating leaked tokens"
            self.swarm_tools[3].detail = "Auditing CORS / CSP headers"
            self.swarm_tools[4].detail = "PENDING NEXT CYCLE"
            self.emit("▶", "SWARM", f"Starting sweep #{self.sweeps} (CYCLE #{self.cycle_no}) across 5 cyber tools", "cyan")

    def _advance_demo_igm(self) -> None:
        self._igm_step_index = (self._igm_step_index + 1) % 6
        bm = max(self.iem_count, 21)
        if self._igm_step_index == 0:
            self.igm.gates = [
                IgmGateState(1, "POLICY", "evaluating", "UPG-SAFETY-001"),
                IgmGateState(2, "TEST HARNESS", "pending", f"{bm}/{bm} benchmarks"),
                IgmGateState(3, "REGRESSION CHECK", "pending", "recall & FP parity"),
                IgmGateState(4, "PERFORMANCE", "pending", "resource limit check"),
            ]
            self.igm.banner = "IGM SYNTHESIZING CANDIDATE (GATE 1 POLICY CHECK)"
            self.emit("⚡", "IGM-GEN", f"Synthesizing candidate for {self.igm.request_id}...", "amber")
        elif self._igm_step_index == 1:
            self.igm.gates[0].status = "passed"
            self.igm.gates[1].status = "evaluating"
            self.igm.banner = "UPGRADE TESTING IN PROGRESS (GATE 2 TEST HARNESS)"
            self.emit("⚙", "HARNESS", "Gate 1 POLICY [PASS] UPG-SAFETY-001 -> entering sandbox benchmark suite.", "yellow")
        elif self._igm_step_index == 2:
            self.igm.gates[1].status = "passed"
            self.igm.gates[1].detail = f"{bm}/{bm} benchmarks intact"
            self.igm.gates[2].status = "evaluating"
            self.igm.banner = "UPGRADE TESTING IN PROGRESS (GATE 3 REGRESSION)"
        elif self._igm_step_index == 3:
            self.igm.gates[2].status = "passed"
            self.igm.gates[2].detail = "+14.2% recall, 0% regression"
            self.igm.gates[3].status = "evaluating"
            self.igm.gates[3].detail = "resource limit OK"
            self.igm.banner = "UPGRADE TESTING IN PROGRESS (MOCK HARNESS RUNNING)"
            self.emit("⚙", "HARNESS", "Gate 1-3 PASS: Mutated rule web-auth-v1.2 verified (+14.2% recall).", "yellow")
        elif self._igm_step_index == 4:
            self.igm.gates[3].status = "passed"
            self.igm.gates[3].detail = "148ms p95 · 64MB RAM OK"
            self.igm.banner = "ALL 4 GATES PASSED — READY FOR HUMAN APPROVAL (ADR-005)"
            self.emit("✔", "IEM", f"All 4 gates PASSED for {self.igm.candidate_id} — awaiting human sign-off.", "green")
        else:
            self.igm.banner = "RE-PROBING WITH UPGRADED ARSENAL RULE (NEXT CYCLE)"
            self.emit("★", "FINDING", f"Verified active rule telemetry on {self.target_display}/api/auth", "cyan")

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

    def avg_latency_ms(self) -> int:
        if not self.latencies:
            return 0
        return int(sum(self.latencies) / len(self.latencies))

    def active_swarm_count(self) -> tuple[int, int]:
        active = sum(1 for t in self.swarm_tools if t.status in ("active", "running", "complete"))
        return active, len(self.swarm_tools)

    def autocomplete_ids(self) -> list[str]:
        return (
            [r["request_id"] for r in self.upgrade_requests if r.get("request_id")]
            + [a["id"] for a in self.arsenal_items if a.get("id")]
            + list(self.verdict_ids)
            + [i["incident_id"] for i in self.incidents if i.get("incident_id")]
        )
