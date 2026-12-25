"""Continuous Offensive White-Hat Hunt Controller for Frugal v2 Scout.

Drives rotating, scope-locked, rate-capped `probe once` passes against an
authorized target in a background daemon thread so Scout continuously probes
from shifting angles, backs off cleanly when the circuit breaker trips (then
runs Frugal's built-in HALF-OPEN recovery check), and stops immediately on
operator Stop / Kill Switch.
"""
from __future__ import annotations

import threading
import time
import uuid
from pathlib import Path
from typing import Any

import config
import scope as scope_mod
from arsenal import registry as arsenal_registry
from orchestrator import probe_loop
from reporter.jsonl_log import append_jsonl_rotated, compact_probe_outcome

from . import cli_bridge


def _utc_now_iso(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if ts is None else ts))


class HuntController:
    """Single-operator background controller for continuous Scout probing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._state: dict[str, Any] = self._default_state()

    @staticmethod
    def _default_state() -> dict[str, Any]:
        return {
            "active": False,
            "state": "idle",  # idle | running_pass | waiting_interval | cooling_down | stopping | paused
            "target": None,
            "item": None,
            "interval_s": 15,
            "max_passes": None,
            "passes_completed": 0,
            "started_at": None,
            "next_pass_at": None,
            "last_item_id": None,
            "last_angle": None,
            "last_error": None,
            "stop_reason": None,
        }

    def is_active(self) -> bool:
        with self._lock:
            return bool(self._state["active"])

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def _emit_log(self, text: str, run_id: str) -> None:
        try:
            append_jsonl_rotated(
                config.TOOL_EVENTS_FILE,
                {"run_id": run_id, "ts": time.time(), "kind": "log", "text": text},
                max_bytes=config.TOOL_EVENTS_MAX_BYTES,
                backup_count=config.TOOL_EVENTS_BACKUP_COUNT,
            )
        except OSError:
            pass

    def _append_run(self, target: str | None, item: str | None, outcome: dict[str, Any]) -> None:
        actual_item, angle_name, compact = compact_probe_outcome(outcome)
        try:
            append_jsonl_rotated(
                config.PROBE_RUNS_FILE,
                {
                    "ts": time.time(),
                    "target": target,
                    "item": item,
                    "actual_item": actual_item or item,
                    "angle": angle_name,
                    "outcome": compact,
                },
                max_bytes=config.PROBE_RUNS_MAX_BYTES,
                backup_count=config.PROBE_RUNS_BACKUP_COUNT,
            )
        except OSError:
            pass

    def _validate_target_fail_closed(self, target: str) -> None:
        is_network = target.startswith(("http://", "https://")) or not Path(target).expanduser().exists()
        if is_network:
            allowed, reason = scope_mod.validate_target(target, scope_path=config.SCOPE_FILE)
            if not allowed:
                raise PermissionError(f"SCOPE BLOCKED: {reason}")
            return
        resolved = Path(target).expanduser().resolve()
        root = config.ROOT.resolve()
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise PermissionError(
                f"SCOPE BLOCKED: local path '{target}' is outside repository root."
            ) from exc

    def start(
        self,
        *,
        target: str | None = None,
        item: str | None = None,
        interval_s: int = 15,
        max_passes: int | None = None,
        reset_breaker: bool = False,
    ) -> dict[str, Any]:
        eff_interval = max(3, min(3600, int(interval_s)))
        eff_max = int(max_passes) if max_passes is not None and int(max_passes) > 0 else None

        policy = scope_mod.load_scope(config.SCOPE_FILE)
        resolved_target = (target.strip() if target else None) or probe_loop.resolve_default_target(policy)
        if not resolved_target:
            raise ValueError(
                "No target specified and no allowlisted URL/host found in scope.json."
            )
        resolved_target = probe_loop.normalize_probe_target(resolved_target)
        self._validate_target_fail_closed(resolved_target)

        clean_item = item.strip() if item else None
        if clean_item and arsenal_registry.get_arsenal_item(clean_item) is None:
            raise LookupError(f"Arsenal item not found: {clean_item}")

        with self._lock:
            if self._state["active"] or cli_bridge.is_pass_running():
                raise RuntimeError("A hunt or probe pass is already active.")

            if reset_breaker:
                probe_loop.reset_circuit_breaker(state_path=config.PROBE_STATE_FILE)

            self._stop_event = threading.Event()
            hunt_id = f"hunt-{uuid.uuid4().hex[:8]}"
            self._state = {
                "active": True,
                "state": "running_pass",
                "target": resolved_target,
                "item": clean_item,
                "interval_s": eff_interval,
                "max_passes": eff_max,
                "passes_completed": 0,
                "started_at": _utc_now_iso(),
                "next_pass_at": None,
                "last_item_id": None,
                "last_angle": None,
                "last_error": None,
                "stop_reason": None,
            }
            thread = threading.Thread(
                target=self._loop,
                args=(hunt_id, resolved_target, clean_item, eff_interval, eff_max, self._stop_event),
                daemon=True,
                name=f"frugal-{hunt_id}",
            )
            self._thread = thread
            thread.start()
            return dict(self._state)

    def _loop(
        self,
        hunt_id: str,
        target: str,
        item: str | None,
        interval_s: int,
        max_passes: int | None,
        stop_event: threading.Event,
    ) -> None:
        item_desc = item or "auto-rotate arsenal"
        self._emit_log(
            f"🎯 Continuous hunt started -> {target} ({item_desc}, interval={interval_s}s)",
            hunt_id,
        )
        completed = 0
        final_state = "idle"
        stop_reason: str | None = None

        try:
            while not stop_event.is_set():
                with self._lock:
                    self._state["state"] = "running_pass"
                    self._state["next_pass_at"] = None

                args = ["probe", "once", "--target", target]
                if item:
                    args += ["--item", item]

                try:
                    outcome = cli_bridge.run_cli_killable(args, tolerate_nonzero=True)
                except cli_bridge.CliKilled:
                    outcome = {"ok": False, "killed": True, "error": "Hunt stopped by operator."}
                    self._append_run(target, item, outcome)
                    stop_reason = "Stopped by operator."
                    self._emit_log("🛑 Hunt stopped by operator.", hunt_id)
                    break
                except cli_bridge.CliError as exc:
                    err_msg = str(exc)
                    outcome = {"ok": False, "error": err_msg}
                    self._append_run(target, item, outcome)
                    with self._lock:
                        self._state["last_error"] = err_msg
                    self._emit_log(f"✖ Hunt pass error: {err_msg}", hunt_id)
                else:
                    self._append_run(target, item, outcome)
                    completed += 1
                    res = outcome.get("result") or {}
                    angle = (outcome.get("angle") or {}).get("angle_name")
                    last_item = res.get("item_id") or (outcome.get("state") or {}).get("last_item_id") or item
                    last_err = outcome.get("error") or res.get("error")
                    with self._lock:
                        self._state["passes_completed"] = completed
                        self._state["last_item_id"] = last_item
                        self._state["last_angle"] = angle
                        self._state["last_error"] = last_err

                    if res.get("blocked"):
                        final_state = "paused"
                        stop_reason = str(res.get("error") or "Scope blocked target.")
                        self._emit_log(f"✖ Hunt paused (scope blocked): {stop_reason}", hunt_id)
                        break

                    if outcome.get("circuit_open"):
                        cb = probe_loop.get_circuit_breaker_status(
                            probe_loop.load_probe_state(config.PROBE_STATE_FILE)
                        )
                        if cb.get("manual_resume") or cb.get("state") == "PAUSED":
                            final_state = "paused"
                            stop_reason = str(cb.get("reason") or "Circuit breaker paused (manual resume required).")
                            self._emit_log(f"✖ Hunt paused: {stop_reason}", hunt_id)
                            break
                        cooldown = max(1, int(cb.get("cooldown_remaining_s") or 10))
                        with self._lock:
                            self._state["state"] = "cooling_down"
                            self._state["next_pass_at"] = time.time() + cooldown
                        self._emit_log(
                            f"⏱ Circuit breaker OPEN — cooling down {cooldown}s before HALF-OPEN recovery check.",
                            hunt_id,
                        )
                        if stop_event.wait(timeout=cooldown):
                            stop_reason = "Stopped by operator during cooldown."
                            self._emit_log("🛑 Hunt stopped by operator during cooldown.", hunt_id)
                            break
                        continue

                if max_passes is not None and completed >= max_passes:
                    stop_reason = f"Reached max_passes ({max_passes})."
                    self._emit_log(f"✓ Hunt finished: {stop_reason}", hunt_id)
                    break

                if stop_event.is_set():
                    stop_reason = "Stopped by operator."
                    self._emit_log("🛑 Hunt stopped by operator.", hunt_id)
                    break

                with self._lock:
                    self._state["state"] = "waiting_interval"
                    self._state["next_pass_at"] = time.time() + interval_s
                if stop_event.wait(timeout=interval_s):
                    stop_reason = "Stopped by operator."
                    self._emit_log("🛑 Hunt stopped by operator.", hunt_id)
                    break
        finally:
            with self._lock:
                self._state["active"] = False
                self._state["state"] = final_state
                self._state["next_pass_at"] = None
                if stop_reason is not None:
                    self._state["stop_reason"] = stop_reason
                self._thread = None

    def stop(self) -> dict[str, Any]:
        with self._lock:
            thread = self._thread
            if self._state["active"]:
                self._state["state"] = "stopping"
            stop_event = self._stop_event

        stop_event.set()
        kill_result = cli_bridge.kill_active_pass()
        if thread is not None and thread.is_alive():
            thread.join(timeout=4.0)

        return {
            "ok": True,
            "status": self.status(),
            "kill_result": kill_result,
        }


controller = HuntController()
