"""Continuous Adversarial Probing Scheduler & Circuit Breaker (Frugal V1).

Rotates across active `arsenal/live/` items against the authorized target,
shifting angle parameters (timing jitter, headers/User-Agent, chain depth) on
every pass, and monitors target health so latency spikes, connection refusals,
or consecutive 5xx responses trip the circuit breaker cleanly.
"""
from __future__ import annotations

import calendar
import json
import math
import sys
import time
import urllib.error
import urllib.request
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
DEFAULT_MAX_LATENCY_STREAK = 2
DEFAULT_MAX_5XX_STREAK = 3
DEFAULT_MAX_CONN_ERRORS = 2
DEFAULT_CB_COOLDOWN_S = 30
DEFAULT_CB_MAX_COOLDOWN_S = 120
DEFAULT_CB_MAX_RETRIES = 3
DEFAULT_HEALTH_PROBE_TIMEOUT_S = 5.0
MAX_AUDIT_EVENTS = 50
MAX_RECENT_LATENCIES = 60


def utc_now_iso(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if ts is None else ts))


def _parse_iso_epoch(raw: str | None) -> float | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        return float(calendar.timegm(time.strptime(raw.strip(), "%Y-%m-%dT%H:%M:%SZ")))
    except (ValueError, OverflowError):
        return None


def default_probe_state() -> dict:
    return {
        "pass_count": 0, "rotation_index": 0, "angle_index": 0,
        "circuit_open": False, "circuit_reason": None, "circuit_trip_kind": None,
        "circuit_tripped_at": None, "circuit_tripped_epoch": None,
        "circuit_opened_at": None, "circuit_cooldown_until": None,
        "circuit_cooldown_s": DEFAULT_CB_COOLDOWN_S,
        "circuit_retry_count": 0, "circuit_max_retries": DEFAULT_CB_MAX_RETRIES,
        "circuit_manual_resume": False,
        "consecutive_failures": 0, "last_pass_at": None,
        "nuclei_shard_cursor": 0,
        "last_target": None, "last_item_id": None, "last_angle": None,
        "recent_latencies": [], "audit_events": [],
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
    state.update({
        "circuit_open": False, "circuit_reason": None, "circuit_trip_kind": None,
        "circuit_tripped_at": None, "circuit_tripped_epoch": None,
        "circuit_opened_at": None, "circuit_cooldown_until": None,
        "circuit_cooldown_s": DEFAULT_CB_COOLDOWN_S,
        "circuit_retry_count": 0, "circuit_manual_resume": False,
        "consecutive_failures": 0,
    })
    _append_audit(state, "circuit_reset", "Operator explicitly reset circuit breaker.")
    save_probe_state(state, state_path)
    return state


def classify_trip_kind(reason: str | None) -> str | None:
    if not reason:
        return None
    low = reason.lower()
    if "latency" in low or "slow" in low or "timeout" in low:
        return "latency"
    if "unreachable" in low or "connection" in low:
        return "unreachable"
    return "errors"


def _compute_backoff_s(retry_count: int, base_cooldown_s: int = DEFAULT_CB_COOLDOWN_S) -> int:
    """Exponential backoff capped at DEFAULT_CB_MAX_COOLDOWN_S (30s -> 60s -> 120s)."""
    return int(min(DEFAULT_CB_MAX_COOLDOWN_S, max(1, base_cooldown_s) * (2 ** max(0, retry_count))))


def get_circuit_breaker_status(state: dict, *, now: float | None = None) -> dict:
    """Pure read-only calculation of CB state (`CLOSED` | `OPEN` | `HALF-OPEN` | `PAUSED`).

    Never mutates `opened_at` or `cooldown_until`. Parses legacy ISO `circuit_tripped_at`
    when `circuit_opened_at` / `circuit_cooldown_until` are absent so old state files
    never freeze permanently at 30s.
    """
    max_retries = int(state.get("circuit_max_retries") or DEFAULT_CB_MAX_RETRIES)
    retry_count = int(state.get("circuit_retry_count") or 0)

    if not state.get("circuit_open"):
        return {
            "state": "CLOSED",
            "trip_kind": None,
            "reason": "",
            "opened_at": None,
            "cooldown_until": None,
            "cooldown_remaining_s": 0,
            "retry_count": 0,
            "max_retries": max_retries,
            "manual_resume": False,
        }

    trip_kind = state.get("circuit_trip_kind") or classify_trip_kind(state.get("circuit_reason"))
    reason = str(state.get("circuit_reason") or "Circuit breaker tripped")
    cooldown_s = int(state.get("circuit_cooldown_s") or DEFAULT_CB_COOLDOWN_S)
    opened_at = state.get("circuit_opened_at")
    if opened_at is None:
        opened_at = state.get("circuit_tripped_epoch")
    if opened_at is None:
        opened_at = _parse_iso_epoch(state.get("circuit_tripped_at"))

    if bool(state.get("circuit_manual_resume")) or retry_count >= max_retries:
        return {
            "state": "PAUSED",
            "trip_kind": trip_kind,
            "reason": reason,
            "opened_at": float(opened_at) if opened_at is not None else None,
            "cooldown_until": None,
            "cooldown_remaining_s": 0,
            "retry_count": retry_count,
            "max_retries": max_retries,
            "manual_resume": True,
        }

    now_ts = time.time() if now is None else float(now)
    cooldown_until = state.get("circuit_cooldown_until")
    if cooldown_until is None:
        if opened_at is not None:
            cooldown_until = float(opened_at) + cooldown_s
        else:
            # No timestamp anywhere -> immediately eligible for HALF-OPEN check instead of frozen 30s loop
            return {
                "state": "HALF-OPEN",
                "trip_kind": trip_kind,
                "reason": reason,
                "opened_at": None,
                "cooldown_until": None,
                "cooldown_remaining_s": 0,
                "retry_count": retry_count,
                "max_retries": max_retries,
                "manual_resume": False,
            }

    remaining = max(0, math.ceil(float(cooldown_until) - now_ts))
    if remaining <= 0:
        return {
            "state": "HALF-OPEN",
            "trip_kind": trip_kind,
            "reason": reason,
            "opened_at": float(opened_at) if opened_at is not None else None,
            "cooldown_until": float(cooldown_until),
            "cooldown_remaining_s": 0,
            "retry_count": retry_count,
            "max_retries": max_retries,
            "manual_resume": False,
        }
    return {
        "state": "OPEN",
        "trip_kind": trip_kind,
        "reason": reason,
        "opened_at": float(opened_at) if opened_at is not None else None,
        "cooldown_until": float(cooldown_until),
        "cooldown_remaining_s": remaining,
        "retry_count": retry_count,
        "max_retries": max_retries,
        "manual_resume": False,
    }


def run_health_probe(
    target: str,
    *,
    timeout_s: float = DEFAULT_HEALTH_PROBE_TIMEOUT_S,
    max_latency_ms: int = DEFAULT_MAX_LATENCY_MS,
) -> dict:
    """Lightweight single-request HTTP HEAD (GET fallback) health check for HALF-OPEN recovery."""
    headers = {"User-Agent": "FrugalProbe/1.0 (health-check)", "Accept": "*/*"}

    def _once(method: str) -> tuple[int, int, str | None]:
        req = urllib.request.Request(target, method=method, headers=headers)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return int(resp.status), int((time.monotonic() - t0) * 1000), None
        except urllib.error.HTTPError as err:
            return int(err.code), int((time.monotonic() - t0) * 1000), None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return 0, int((time.monotonic() - t0) * 1000), str(exc)

    status, latency_ms, err = _once("HEAD")
    if status in (405, 501):
        status, latency_ms, err = _once("GET")

    healthy = (100 <= status < 500) and (latency_ms <= max_latency_ms) and (err is None)
    if err:
        reason = f"Recovery probe unreachable: {err}"
    elif status >= 500 or status == 0:
        reason = f"Recovery probe HTTP {status}"
    elif latency_ms > max_latency_ms:
        reason = f"Recovery probe slow ({latency_ms}ms > {max_latency_ms}ms)"
    else:
        reason = None
    return {
        "ok": healthy,
        "status_code": status,
        "latency_ms": latency_ms,
        "error": reason,
        "url": target,
    }


def attempt_half_open_recovery(
    target: str,
    *,
    state_path: Path = config.PROBE_STATE_FILE,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
    max_latency_ms: int = DEFAULT_MAX_LATENCY_MS,
    health_prober: Callable | None = None,
    on_event: Callable[[str], None] | None = None,
    on_telemetry: Callable[[dict], None] | None = None,
    now: float | None = None,
) -> dict:
    """Execute ONE lightweight recovery probe in HALF-OPEN and transition to CLOSED or OPEN (with backoff)."""
    state = load_probe_state(state_path)
    now_ts = time.time() if now is None else float(now)

    allowed, scope_reason = scope.validate_target(target, policy=scope_policy, scope_path=scope_path)
    if not allowed:
        return {"ok": False, "recovered": False, "circuit_open": True, "manual_resume": True, "state": state, "error": f"SCOPE BLOCKED: {scope_reason}"}

    if on_event:
        on_event(f"ℹ CB HALF-OPEN — running single recovery probe -> {target}")

    probe_fn = health_prober or run_health_probe
    hres = probe_fn(target, max_latency_ms=max_latency_ms)
    lat_ms = int(hres.get("latency_ms", 0))
    status_code = int(hres.get("status_code", 0))

    if on_telemetry:
        on_telemetry({
            "kind": "health",
            "item_id": "cb-health-probe",
            "url": target,
            "status_code": status_code,
            "latency_ms": lat_ms,
        })
    if lat_ms > 0:
        recent = list(state.get("recent_latencies") or [])
        recent.append(lat_ms)
        state["recent_latencies"] = recent[-MAX_RECENT_LATENCIES:]

    if hres.get("ok"):
        state.update({
            "circuit_open": False,
            "circuit_reason": None,
            "circuit_trip_kind": None,
            "circuit_tripped_at": None,
            "circuit_tripped_epoch": None,
            "circuit_opened_at": None,
            "circuit_cooldown_until": None,
            "circuit_cooldown_s": DEFAULT_CB_COOLDOWN_S,
            "circuit_retry_count": 0,
            "circuit_manual_resume": False,
            "consecutive_failures": 0,
        })
        _append_audit(state, "circuit_recovered", f"HALF-OPEN health probe OK ({lat_ms}ms, HTTP {status_code}) -> CLOSED.")
        save_probe_state(state, state_path)
        if on_event:
            on_event(f"✔ CB CLOSED — recovery probe succeeded ({lat_ms}ms, HTTP {status_code}); resuming.")
        return {
            "ok": True,
            "recovered": True,
            "circuit_open": False,
            "manual_resume": False,
            "cooldown_remaining_s": 0,
            "health": hres,
            "state": state,
        }

    # Recovery failed -> increment retry count & apply exponential backoff (or PAUSED MANUAL RESUME)
    max_retries = int(state.get("circuit_max_retries") or DEFAULT_CB_MAX_RETRIES)
    new_retry = int(state.get("circuit_retry_count") or 0) + 1
    fail_reason = str(hres.get("error") or f"Recovery probe failed (HTTP {status_code}, {lat_ms}ms)")
    trip_kind = classify_trip_kind(fail_reason) or state.get("circuit_trip_kind") or "errors"

    if new_retry >= max_retries:
        state.update({
            "circuit_open": True,
            "circuit_reason": fail_reason,
            "circuit_trip_kind": trip_kind,
            "circuit_tripped_at": utc_now_iso(now_ts),
            "circuit_tripped_epoch": now_ts,
            "circuit_opened_at": now_ts,
            "circuit_cooldown_until": None,
            "circuit_retry_count": new_retry,
            "circuit_manual_resume": True,
            "consecutive_failures": int(state.get("consecutive_failures", 0)) + 1,
        })
        _append_audit(state, "circuit_paused_manual", f"Recovery failed ({new_retry}/{max_retries}): {fail_reason}")
        save_probe_state(state, state_path)
        msg = f"PAUSED (MANUAL RESUME): recovery probe failed {new_retry}/{max_retries} ({fail_reason}). Press 'o' or run '/cb reset'."
        if on_event:
            on_event(f"✖ {msg}")
        return {
            "ok": False,
            "recovered": False,
            "circuit_open": True,
            "manual_resume": True,
            "cooldown_remaining_s": 0,
            "retry_count": new_retry,
            "health": hres,
            "state": state,
            "error": msg,
        }

    next_cd = _compute_backoff_s(new_retry)
    state.update({
        "circuit_open": True,
        "circuit_reason": fail_reason,
        "circuit_trip_kind": trip_kind,
        "circuit_tripped_at": utc_now_iso(now_ts),
        "circuit_tripped_epoch": now_ts,
        "circuit_opened_at": now_ts,
        "circuit_cooldown_until": now_ts + next_cd,
        "circuit_cooldown_s": next_cd,
        "circuit_retry_count": new_retry,
        "circuit_manual_resume": False,
        "consecutive_failures": int(state.get("consecutive_failures", 0)) + 1,
    })
    _append_audit(state, "circuit_reopened", f"HALF-OPEN failed ({new_retry}/{max_retries}, backoff={next_cd}s): {fail_reason}")
    save_probe_state(state, state_path)
    msg = f"HALF-OPEN recovery failed ({fail_reason}) -> OPEN (backoff {next_cd}s, retry {new_retry}/{max_retries})."
    if on_event:
        on_event(f"⏱ {msg}")
    return {
        "ok": False,
        "recovered": False,
        "circuit_open": True,
        "manual_resume": False,
        "cooldown_remaining_s": next_cd,
        "opened_at": now_ts,
        "retry_count": new_retry,
        "health": hres,
        "state": state,
        "error": msg,
    }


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
    max_latency_streak: int = DEFAULT_MAX_LATENCY_STREAK,
    max_5xx_streak: int = DEFAULT_MAX_5XX_STREAK,
    max_conn_errors: int = DEFAULT_MAX_CONN_ERRORS,
) -> tuple[bool, str | None]:
    """Return (healthy, trip_reason) from per-probe HTTP/latency telemetry.

    Differentiates normal sequential multi-endpoint sweeps (where one isolated
    request may jitter slightly over `max_latency_ms`) from sustained latency
    degradation (`max_latency_streak` consecutive slow requests) or severe
    single-request stalls (`> 2 * max_latency_ms`).
    """
    streak_5xx = conn_errors = latency_streak = 0
    extreme_latency_ms = max_latency_ms * 2
    for ev in health_events:
        code, latency = int(ev.get("status_code", 0)), int(ev.get("latency_ms", 0))
        conn_errors = (conn_errors + 1) if code == 0 else 0
        if conn_errors >= max_conn_errors:
            return False, f"Target unreachable ({conn_errors} connection failures)."
        streak_5xx = (streak_5xx + 1) if 500 <= code <= 599 else 0
        if streak_5xx >= max_5xx_streak:
            return False, f"Target returned {streak_5xx} consecutive 5xx responses."
        if latency > extreme_latency_ms:
            return False, f"Target severe latency spike ({latency}ms > {extreme_latency_ms}ms)."
        latency_streak = (latency_streak + 1) if latency > max_latency_ms else 0
        if latency_streak >= max_latency_streak:
            return False, f"Sustained target latency ({latency_streak} consecutive requests > {max_latency_ms}ms, last {latency}ms)."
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
    on_line: Callable[[str, str], None] | None = None,
    run_id: str | None = None,
    health_prober: Callable | None = None,
    reset_breaker: bool = False,
    now: float | None = None,
    max_latency_ms: int = DEFAULT_MAX_LATENCY_MS,
    max_5xx_streak: int = DEFAULT_MAX_5XX_STREAK,
) -> dict:
    """Execute one rotating, angle-shifted probe pass with circuit-breaker checks."""
    now_ts = time.time() if now is None else float(now)
    if reset_breaker:
        state = reset_circuit_breaker(state_path)
    else:
        state = load_probe_state(state_path)

    active_policy = scope_policy if scope_policy is not None else scope.load_scope(scope_path)
    raw_target = target or resolve_default_target(active_policy)
    cb = get_circuit_breaker_status(state, now=now_ts)

    if state.get("circuit_open"):
        if cb["manual_resume"]:
            return {
                "ok": False, "circuit_open": True, "manual_resume": True,
                "cooldown_remaining_s": 0, "opened_at": cb["opened_at"],
                "retry_count": cb["retry_count"], "state": state,
                "error": (
                    f"Circuit breaker PAUSED (MANUAL RESUME) after {cb['retry_count']}/{cb['max_retries']} failed recovery retries: "
                    f"{state.get('circuit_reason')}. Press 'o' or run `/cb reset` to resume."
                ),
            }
        if cb["state"] == "OPEN":
            rem = cb["cooldown_remaining_s"]
            kind_lbl = (cb["trip_kind"] or "error").upper()
            return {
                "ok": False, "circuit_open": True, "manual_resume": False,
                "cooldown_remaining_s": rem, "opened_at": cb["opened_at"],
                "retry_count": cb["retry_count"], "state": state,
                "error": (
                    f"Circuit breaker OPEN ({kind_lbl}, retry in {rem}s): {state.get('circuit_reason')}. "
                    "Press 'o' or run `/cb reset` to resume immediately."
                ),
            }
        if cb["state"] == "HALF-OPEN":
            if not raw_target:
                return {"ok": False, "circuit_open": True, "state": state, "error": "No target configured for HALF-OPEN recovery probe."}
            chosen_health_target = normalize_probe_target(raw_target)
            # Only run lightweight HTTP health probe when no custom test executor overrides it, OR when health_prober is explicitly passed
            if health_prober is not None or executor is None:
                rec = attempt_half_open_recovery(
                    chosen_health_target,
                    state_path=state_path,
                    scope_policy=active_policy,
                    scope_path=scope_path,
                    max_latency_ms=max_latency_ms,
                    health_prober=health_prober,
                    on_event=on_event,
                    on_telemetry=on_telemetry,
                    now=now_ts,
                )
                if not rec.get("recovered"):
                    return rec
                state = rec["state"]
            elif on_event:
                on_event("ℹ CB HALF-OPEN — running recovery probe pass...")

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
        if executor is None:
            from sandbox import runner as sandbox_runner
            from tools import registry as tools_registry

            all_items_by_id = {
                i["id"]: i
                for i in arsenal_registry.list_arsenal(default_dir=default_dir, live_dir=live_dir)
            }
            docker_images = tools_registry.DOCKER_TOOL_IMAGES

            def _item_missing_image(cand: dict) -> bool:
                data = cand.get("data") or {}
                tids: list[str] = []
                if data.get("tool_id"):
                    tids.append(str(data["tool_id"]))
                if cand.get("kind") == "chain":
                    for step in data.get("steps") or []:
                        sub = all_items_by_id.get(step.get("item_id", ""))
                        sub_tid = (sub.get("data") or {}).get("tool_id") if sub else None
                        if sub_tid:
                            tids.append(str(sub_tid))
                for tid in tids:
                    img = docker_images.get(tid)
                    if img and not sandbox_runner.image_available(img)[0]:
                        return True
                return False

            ready_items = [cand for cand in applicable if not _item_missing_image(cand)]
            if ready_items:
                applicable = ready_items
        selected = applicable[state["rotation_index"] % len(applicable)]

    angle = select_next_angle(state["angle_index"])
    if ((selected.get("data") or {}).get("tool_id")) == "nuclei":
        cursor = int(state.get("nuclei_shard_cursor", 0))
        angle["shard_index"] = cursor % config.NUCLEI_SHARD_COUNT
        state["nuclei_shard_cursor"] = cursor + 1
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
        exec_kwargs["on_line"] = on_line
        exec_kwargs["run_id"] = run_id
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

    # Persist real per-probe latency samples for cross-session/post-trip Braille graphing
    hevs = result.get("health_events") or []
    if hevs:
        recent = list(state.get("recent_latencies") or [])
        for hev in hevs:
            lat_val = int(hev.get("latency_ms", 0))
            if lat_val > 0:
                recent.append(lat_val)
        state["recent_latencies"] = recent[-MAX_RECENT_LATENCIES:]

    healthy, trip_reason = evaluate_target_health(
        hevs, max_latency_ms=max_latency_ms, max_5xx_streak=max_5xx_streak
    )
    if not healthy:
        trip_kind = classify_trip_kind(trip_reason)
        trip_now = time.time() if now is None else float(now)
        # Set opened_at / cooldown_until ONCE on transition CLOSED -> OPEN
        base_cd = DEFAULT_CB_COOLDOWN_S
        state.update({
            "circuit_open": True,
            "circuit_reason": trip_reason,
            "circuit_trip_kind": trip_kind,
            "circuit_tripped_at": utc_now_iso(trip_now),
            "circuit_tripped_epoch": trip_now,
            "circuit_opened_at": trip_now,
            "circuit_cooldown_until": trip_now + base_cd,
            "circuit_cooldown_s": base_cd,
            "circuit_retry_count": 0,
            "circuit_manual_resume": False,
            "consecutive_failures": int(state.get("consecutive_failures", 0)) + 1,
        })
        _append_audit(state, "circuit_tripped", f"[{trip_kind}] {selected['id']} on {chosen_target}: {trip_reason}")
    else:
        if state.get("circuit_open"):
            state.update({
                "circuit_open": False,
                "circuit_reason": None,
                "circuit_trip_kind": None,
                "circuit_tripped_at": None,
                "circuit_tripped_epoch": None,
                "circuit_opened_at": None,
                "circuit_cooldown_until": None,
                "circuit_cooldown_s": DEFAULT_CB_COOLDOWN_S,
                "circuit_retry_count": 0,
                "circuit_manual_resume": False,
            })
            _append_audit(state, "circuit_recovered", f"HALF-OPEN recovery pass succeeded ({selected['id']}).")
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
