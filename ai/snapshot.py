"""Compact live context snapshot & prompt builder for Frugal's AI Interpreter."""
from __future__ import annotations

from collections import OrderedDict
from typing import Any

SYSTEM_PROMPT = """You are Frugal's concise, grounded live security operations interpreter.
Analyze ONLY the provided real-time Frugal telemetry snapshot. Never invent findings, endpoints, or tools.

Respond in plain text (no markdown code fences, max 10-12 short lines total) using EXACTLY these 3 headings:
1. What's Happening:
   - 1-2 short bullets summarizing the active cycle, circuit breaker state, and any tool errors or missing images.
2. Key Risks / Findings:
   - 2-3 short prioritized bullets of real open findings (group repeated categories like missing_hsts). Say "None open" if 0 open findings.
3. Recommended Next Action:
   - 1-2 concrete, immediate next steps (exact command or check, e.g. `docker pull projectdiscovery/nuclei:latest`, inspect `/.env`, or add HSTS header).
"""


def build_live_snapshot(engine: Any, *, max_events: int = 20) -> str:
    """Serialize live `LiveTelemetryEngine` state into a compact plain-text snapshot."""
    hpct = engine.health_pct()
    hpct_str = f"{hpct}%" if hpct is not None else "N/A"
    avg_ms = engine.avg_latency_ms()
    avg_str = f"{avg_ms}ms" if avg_ms is not None else "N/A"

    cb_detail = engine.circuit_state
    if engine.circuit_trip_kind:
        cb_detail += f" ({engine.circuit_trip_kind})"
    if engine.circuit_cooldown_remaining_s > 0:
        cb_detail += f", cooldown={engine.circuit_cooldown_remaining_s}s"
    if engine.circuit_manual_resume:
        cb_detail += ", MANUAL_RESUME_REQUIRED"

    lines: list[str] = [
        "=== FRUGAL LIVE STATE SNAPSHOT ===",
        f"Target: {engine.target_display} | Scope: {engine.scope_status} ({engine.scope_reason})",
        f"Cycle/Sweeps: #{engine.sweeps} | Health: {hpct_str} | Avg Latency: {avg_str} | RPS: {engine.measured_rps():.1f}/{engine.rps_cap:.1f}",
        f"Circuit Breaker: {cb_detail} | Retries: {engine.circuit_retry_count}/{engine.circuit_max_retries}",
        f"IEM Protected Benchmarks: {'SEALED' if engine.iem_ok else 'ALERT'} ({engine.iem_intact}/{engine.iem_total}) | Sandbox: {engine.sandbox_detail}",
        f"Counters: probes={engine.probes_total}, pass={engine.probes_pass}, err={engine.probes_err}, captured_errors={len(engine.error_details)}",
        "",
        "--- Swarm Tools (arsenal/registry.py) ---",
    ]

    for st in engine.tool_states.values():
        extra = ""
        if st.error_summary:
            extra = f" | note={st.error_summary}"
        elif st.elapsed_ms is not None:
            extra = f" | {st.elapsed_ms}ms, findings={st.findings_count}"
        lines.append(f"- {st.tool_id} ({st.kind}, {st.source} v{st.version}): {st.status}{extra}")

    counts = engine.severity_counts()
    lines.extend([
        "",
        f"--- Deduplicated Incidents (CRIT:{counts['critical']} HIGH:{counts['high']} MED:{counts['medium']} LOW:{counts['low']} OPEN:{counts['open']} MITIGATED:{counts['mitigated']}) ---",
    ])

    if not engine.incidents:
        lines.append("- 0 incidents recorded.")
    else:
        # Group duplicates cleanly so the prompt stays compact
        grouped: OrderedDict[tuple[str, str, str], list[dict[str, Any]]] = OrderedDict()
        for inc in engine.incidents:
            key = (
                str(inc.get("status", "open")).upper(),
                str(inc.get("severity", "medium")).upper(),
                str(inc.get("vuln_class", "unknown")),
            )
            grouped.setdefault(key, []).append(inc)
        for (status_lbl, sev_lbl, vclass), group in list(grouped.items())[:12]:
            ids = ", ".join(str(r.get("incident_id", "?")) for r in group[:4])
            if len(group) > 4:
                ids += f" (+{len(group) - 4} more)"
            eps = ", ".join(str(r.get("location") or r.get("target") or "") for r in group[:4])
            occ = sum(int(r.get("occurrence_count", 1)) for r in group)
            lines.append(f"- [{sev_lbl}] ({status_lbl}) {vclass} x{occ} | IDs: {ids} | Endpoints: {eps}")

    lines.extend(["", "--- IGM Self-Improvement Pipeline ---"])
    if engine.igm.request_id:
        lines.append(f"Active Request: {engine.igm.request_id} ({engine.igm.friction_type} -> {engine.igm.target_arsenal_id})")
    else:
        lines.append("Active Request: None pending")
    for g in engine.igm.gates:
        lines.append(f"- Gate {g.gate_no} ({g.name}): {g.status} — {g.detail}")
    lines.append(f"Pipeline Status: {engine.igm.banner}")

    lines.extend(["", f"--- Last {max_events} Live Event Stream Lines ---"])
    recent_events = list(engine.events)[-max_events:]
    if not recent_events:
        lines.append("- (no events yet)")
    else:
        for ev in recent_events:
            lines.append(f"[{ev.timestamp}] {ev.icon} [{ev.tag}] {ev.message}")

    return "\n".join(lines)
