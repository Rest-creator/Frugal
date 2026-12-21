"""Continuous Adversarial Probing Scheduler & Circuit Breaker (Frugal V1).

Rotates across active `arsenal/live/` items against the authorized target,
shifting angle parameters (timing jitter, headers/User-Agent, chain depth) on
every pass, and monitors target health so latency spikes, connection refusals,
or consecutive 5xx responses trip the circuit breaker cleanly.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from prober import adversarial_runner  # noqa: E402

ANGLE_PRESETS: tuple[dict, ...] = (
    {"angle_name": "baseline-fast", "jitter_ms": [0, 100], "headers": {"User-Agent": "FrugalProbe/1.0 (baseline)", "Accept": "*/*"}, "max_discovered_urls": 3},
    {"angle_name": "low-and-slow-browser", "jitter_ms": [250, 750], "headers": {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) FrugalAudit/1.0", "Accept": "text/html,application/json"}, "max_discovered_urls": 5},
    {"angle_name": "api-client-deep", "jitter_ms": [100, 350], "headers": {"User-Agent": "FrugalAPIClient/1.0", "Accept": "application/json"}, "max_discovered_urls": 8},
)

DEFAULT_MAX_LATENCY_MS = 3000
DEFAULT_MAX_5XX_STREAK = 3
DEFAULT_MAX_CONN_ERRORS = 2
MAX_AUDIT_EVENTS = 50


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def default_probe_state() -> dict:
    return {
        "pass_count": 0, "rotation_index": 0, "angle_index": 0,
        "circuit_open": False, "circuit_reason": None, "circuit_tripped_at": None,
        "consecutive_failures": 0, "last_pass_at": None,
        "last_target": None, "last_item_id": None, "last_angle": None, "audit_events": [],
    }


def load_probe_state(state_path: Path = config.PROBE_STATE_FILE) -> dict:
    if not state_path.exists():
        return default_probe_state()
    try:
        data = json.loads(state_path.read_text())
        if isinstance(data, dict):
            return {**default_probe_state(), **data}
    except (OSError, json.JSONDecodeError):
        pass
    return default_probe_state()


def save_probe_state(state: dict, state_path: Path = config.PROBE_STATE_FILE) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state["audit_events"] = list(state.get("audit_events") or [])[-MAX_AUDIT_EVENTS:]
    state_path.write_text(json.dumps(state, indent=2) + "\n")


def _append_audit(state: dict, event_type: str, detail: str) -> None:
    events = list(state.get("audit_events") or [])
    events.append({"at": utc_now_iso(), "event": event_type, "detail": detail})
    state["audit_events"] = events[-MAX_AUDIT_EVENTS:]


def reset_circuit_breaker(state_path: Path = config.PROBE_STATE_FILE) -> dict:
    state = load_probe_state(state_path)
    state.update({"circuit_open": False, "circuit_reason": None, "circuit_tripped_at": None, "consecutive_failures": 0})
    _append_audit(state, "circuit_reset", "Operator explicitly reset circuit breaker.")
    save_probe_state(state, state_path)
    return state


def select_next_angle(angle_index: int) -> dict:
    return json.loads(json.dumps(ANGLE_PRESETS[angle_index % len(ANGLE_PRESETS)]))


def resolve_default_target(scope_policy: dict | None) -> str | None:
    if not scope_policy:
        return None
    urls = [u for u in scope_policy.get("allowlisted_urls", []) if isinstance(u, str) and u.strip()]
    if urls:
        return urls[0]
    hosts = [h for h in scope_policy.get("allowlisted_hosts", []) if isinstance(h, str) and h.strip()]
    return f"https://{hosts[0]}" if hosts else None


def normalize_probe_target(target: str) -> str:
    """Normalize bare domains/hosts to `https://<host>` so URL arsenal items apply."""
    cleaned = target.strip()
    if cleaned.startswith(("http://", "https://")) or Path(cleaned).expanduser().exists():
        return cleaned
    return f"https://{cleaned}"


def _target_kind(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return "url"
    return "path" if Path(target).expanduser().exists() else "host"


def evaluate_target_health(
    health_events: list[dict],
    *,
    max_latency_ms: int = DEFAULT_MAX_LATENCY_MS,
    max_5xx_streak: int = DEFAULT_MAX_5XX_STREAK,
    max_conn_errors: int = DEFAULT_MAX_CONN_ERRORS,
) -> tuple[bool, str | None]:
    """Return (healthy, trip_reason) from per-probe HTTP/latency telemetry."""
    streak_5xx = conn_errors = 0
    for ev in health_events:
        code, latency = int(ev.get("status_code", 0)), int(ev.get("latency_ms", 0))
        conn_errors = (conn_errors + 1) if code == 0 else 0
        if conn_errors >= max_conn_errors:
            return False, f"Target unreachable ({conn_errors} connection failures)."
        streak_5xx = (streak_5xx + 1) if 500 <= code <= 599 else 0
        if streak_5xx >= max_5xx_streak:
            return False, f"Target returned {streak_5xx} consecutive 5xx responses."
        if latency > max_latency_ms:
            return False, f"Target latency spike detected ({latency}ms > {max_latency_ms}ms)."
    return True, None


def run_probe_pass(
    target: str | None = None,
    *,
    item_id: str | None = None,
    state_path: Path = config.PROBE_STATE_FILE,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
    default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    live_dir: Path = config.ARSENAL_LIVE_DIR,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    candidates_dir: Path = config.CANDIDATES_DIR,
    executor: Callable | None = None,
    on_event: Callable[[str], None] | None = None,
    on_step: Callable[[str, str], None] | None = None,
    on_telemetry: Callable[[dict], None] | None = None,
    max_latency_ms: int = DEFAULT_MAX_LATENCY_MS,
    max_5xx_streak: int = DEFAULT_MAX_5XX_STREAK,
) -> dict:
    """Execute one rotating, angle-shifted probe pass with circuit-breaker checks."""
    state = load_probe_state(state_path)
    if state.get("circuit_open"):
        return {
            "ok": False, "circuit_open": True, "state": state,
            "error": f"Circuit breaker is OPEN ({state.get('circuit_reason')}). Run `frugal probe status --reset-breaker` to resume.",
        }

    active_policy = scope_policy if scope_policy is not None else scope.load_scope(scope_path)
    raw_target = target or resolve_default_target(active_policy)
    if not raw_target:
        return {"ok": False, "circuit_open": False, "state": state, "error": "No target specified and no allowlisted URL/host found in scope.json."}
    chosen_target = normalize_probe_target(raw_target)

    tkind = _target_kind(chosen_target)
    if item_id:
        selected = arsenal_registry.get_arsenal_item(item_id, default_dir=default_dir, live_dir=live_dir)
        if selected is None:
            return {"ok": False, "circuit_open": False, "state": state, "error": f"Arsenal item not found: {item_id}"}
    else:
        applicable = [i for i in arsenal_registry.list_arsenal(default_dir=default_dir, live_dir=live_dir) if tkind in i.get("target_types", [])]
        if not applicable:
            return {"ok": False, "circuit_open": False, "state": state, "error": f"No active arsenal items match target type '{tkind}'."}
        selected = applicable[state["rotation_index"] % len(applicable)]

    angle = select_next_angle(state["angle_index"])
    if on_step:
        on_step(selected["id"], f"angle:{angle['angle_name']}")
    if on_event:
        on_event(f"▶ Firing {selected['id']} -> {chosen_target} (angle: {angle['angle_name']})")
    exec_fn = executor or adversarial_runner.execute_arsenal_item
    exec_kwargs = {
        "angle_overrides": angle, "scope_policy": active_policy, "scope_path": scope_path,
        "default_dir": default_dir, "live_dir": live_dir, "ledger_path": ledger_path,
        "candidates_dir": candidates_dir,
    }
    if executor is None:
        exec_kwargs["on_event"] = on_event
        exec_kwargs["on_step"] = on_step
        exec_kwargs["on_telemetry"] = on_telemetry
    result = exec_fn(selected["id"], chosen_target, **exec_kwargs)

    state.update({
        "pass_count": int(state.get("pass_count", 0)) + 1,
        "rotation_index": int(state.get("rotation_index", 0)) + 1,
        "angle_index": int(state.get("angle_index", 0)) + 1,
        "last_pass_at": utc_now_iso(), "last_target": chosen_target,
        "last_item_id": selected["id"], "last_angle": angle.get("angle_name"),
    })

    if result.get("blocked"):
        _append_audit(state, "scope_blocked", str(result.get("error")))
        save_probe_state(state, state_path)
        return {"ok": False, "circuit_open": False, "result": result, "angle": angle, "state": state}

    healthy, trip_reason = evaluate_target_health(
        result.get("health_events") or [], max_latency_ms=max_latency_ms, max_5xx_streak=max_5xx_streak
    )
    if not healthy:
        state.update({
            "circuit_open": True, "circuit_reason": trip_reason,
            "circuit_tripped_at": utc_now_iso(),
            "consecutive_failures": int(state.get("consecutive_failures", 0)) + 1,
        })
        _append_audit(state, "circuit_tripped", f"{selected['id']} on {chosen_target}: {trip_reason}")
    else:
        state["consecutive_failures"] = 0
        _append_audit(
            state, "pass_complete",
            f"pass={state['pass_count']} item={selected['id']} angle={angle['angle_name']} "
            f"created={len((result.get('incidents') or {}).get('created', []))} upgrades={len(result.get('upgrade_requests') or [])}",
        )

    save_probe_state(state, state_path)
    return {"ok": bool(result.get("ok")) and healthy, "circuit_open": bool(state["circuit_open"]), "result": result, "angle": angle, "state": state}


def run_continuous_loop(
    target: str | None = None,
    *,
    interval_s: int = 30,
    max_passes: int | None = None,
    state_path: Path = config.PROBE_STATE_FILE,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
    on_pass: Callable[[dict], None] | None = None,
    executor: Callable | None = None,
) -> list[dict]:
    """Run rotating probe passes until `max_passes`, circuit trip, or Ctrl+C."""
    outcomes: list[dict] = []
    try:
        while max_passes is None or len(outcomes) < max_passes:
            outcome = run_probe_pass(
                target=target, state_path=state_path, scope_policy=scope_policy,
                scope_path=scope_path, executor=executor,
            )
            outcomes.append(outcome)
            if on_pass:
                on_pass(outcome)
            if outcome.get("circuit_open") or (outcome.get("result") or {}).get("blocked"):
                break
            if max_passes is not None and len(outcomes) >= max_passes:
                break
            if interval_s > 0:
                time.sleep(interval_s)
    except KeyboardInterrupt:
        pass
    return outcomes
