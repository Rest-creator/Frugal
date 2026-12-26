"""Multi-System Continuous Offensive White-Hat Hunt Controller for Frugal v2 Scout.

Manages concurrent, scope-locked, rate-capped `probe once` loops — one isolated
daemon thread, process-group kill slot, and `probe_state_<target>.json` circuit
breaker per authorized target — so Scout can continuously probe multiple systems
at once without cross-target state collisions.
"""
from __future__ import annotations

import hashlib
import re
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

MAX_CONCURRENT_HUNTS = 6
_SLUG_RE = re.compile(r"[^A-Za-z0-9]+")


def _utc_now_iso(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if ts is None else ts))


def state_file_for_target(target: str) -> Path:
    """Return an isolated per-target probe_state JSON path so concurrent hunts
    never race on pass counts, rotation indices, or circuit-breaker state."""
    norm = probe_loop.normalize_probe_target(target)
    slug = _SLUG_RE.sub("_", norm).strip("_")[:48] or "target"
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:6]
    return config.PROBE_STATE_FILE.parent / f"probe_state_{slug}_{digest}.json"


def list_authorized_targets(policy: dict | None) -> list[str]:
    """Derive deduplicated normalized targets from `scope.json`."""
    if not isinstance(policy, dict):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in list(policy.get("allowlisted_hosts") or []):
        h = str(raw or "").strip()
        if not h:
            continue
        norm = probe_loop.normalize_probe_target(h)
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    for raw in list(policy.get("allowlisted_urls") or []):
        u = str(raw or "").strip().rstrip("/")
        if not u:
            continue
        norm = probe_loop.normalize_probe_target(u)
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


class _HuntEntry:
    __slots__ = ("target", "stop_event", "thread", "state", "state_file")

    def __init__(self, target: str, stop_event: threading.Event, state: dict[str, Any], state_file: Path):
        self.target = target
        self.stop_event = stop_event
        self.thread: threading.Thread | None = None
        self.state = state
        self.state_file = state_file


class HuntController:
    """Multi-target background controller for continuous Scout probing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hunts: dict[str, _HuntEntry] = {}

    @staticmethod
    def _default_record(target: str | None = None) -> dict[str, Any]:
        return {
            "active": False,
            "state": "idle",  # idle | running_pass | waiting_interval | cooling_down | stopping | paused
            "target": target,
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
            "circuit_open": False,
            "circuit_reason": None,
        }

    def is_active(self, target: str | None = None) -> bool:
        with self._lock:
            if target is not None:
                norm = probe_loop.normalize_probe_target(target)
                entry = self._hunts.get(norm)
                return bool(entry and entry.state["active"])
            return any(e.state["active"] for e in self._hunts.values())

    def status(self) -> dict[str, Any]:
        with self._lock:
            records = [dict(e.state) for e in self._hunts.values()]
        records.sort(key=lambda r: (0 if r.get("active") else 1, str(r.get("target") or "")))
        active_recs = [r for r in records if r.get("active")]
        if not records:
            base = self._default_record(None)
            return {**base, "active_count": 0, "hunts": []}

        primary = active_recs[0] if active_recs else records[0]
        total_passes = sum(int(r.get("passes_completed") or 0) for r in active_recs) if active_recs else int(primary.get("passes_completed") or 0)
        return {
            **primary,
            "active": bool(active_recs),
            "active_count": len(active_recs),
            "passes_completed": total_passes,
            "target": primary.get("target") if len(active_recs) <= 1 else f"{len(active_recs)} systems",
            "hunts": records,
        }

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
        allowed, reason = scope_mod.validate_path(target, scope_path=config.SCOPE_FILE)
        if not allowed:
            raise PermissionError(f"SCOPE BLOCKED: {reason}")

    def _resolve_requested_targets(
        self,
        *,
        policy: dict | None,
        target: str | None,
        targets: list[str] | None,
        all_targets: bool,
    ) -> list[str]:
        raw_list: list[str] = []
        if all_targets:
            raw_list = list_authorized_targets(policy)
        elif targets:
            raw_list = [str(t).strip() for t in targets if str(t or "").strip()]
        elif target and target.strip():
            raw_list = [target.strip()]
        else:
            default_t = probe_loop.resolve_default_target(policy)
            if default_t:
                raw_list = [default_t]

        deduped: list[str] = []
        seen: set[str] = set()
        for raw in raw_list:
            norm = probe_loop.normalize_probe_target(raw)
            if norm and norm not in seen:
                seen.add(norm)
                deduped.append(norm)
        return deduped

    def start(
        self,
        *,
        target: str | None = None,
        targets: list[str] | None = None,
        all_targets: bool = False,
        item: str | None = None,
        interval_s: int = 15,
        max_passes: int | None = None,
        reset_breaker: bool = False,
    ) -> dict[str, Any]:
        eff_interval = max(3, min(3600, int(interval_s)))
        eff_max = int(max_passes) if max_passes is not None and int(max_passes) > 0 else None

        policy = scope_mod.load_scope(config.SCOPE_FILE)
        requested = self._resolve_requested_targets(
            policy=policy, target=target, targets=targets, all_targets=all_targets
        )
        if not requested:
            raise ValueError(
                "No target specified and no allowlisted URL/host found in scope.json."
            )

        # Fail-closed validate EVERY target before spawning any hunt thread
        for tgt in requested:
            self._validate_target_fail_closed(tgt)

        clean_item = item.strip() if item else None
        if clean_item and arsenal_registry.get_arsenal_item(clean_item) is None:
            raise LookupError(f"Arsenal item not found: {clean_item}")

        multi_request = all_targets or bool(targets and len(requested) > 1)
        with self._lock:
            active_now = sum(1 for e in self._hunts.values() if e.state["active"])
            to_start: list[str] = []
            for tgt in requested:
                existing = self._hunts.get(tgt)
                already_active = bool(existing and existing.state["active"]) or cli_bridge.is_pass_running(tgt)
                if already_active:
                    if not multi_request:
                        raise RuntimeError(f"A hunt or probe pass is already active for {tgt}.")
                    continue
                to_start.append(tgt)

            if not to_start:
                raise RuntimeError("All requested targets already have an active hunt.")

            if active_now + len(to_start) > MAX_CONCURRENT_HUNTS:
                raise RuntimeError(
                    f"Concurrency limit reached: max {MAX_CONCURRENT_HUNTS} simultaneous hunts "
                    f"({active_now} active, {len(to_start)} requested)."
                )

            for tgt in to_start:
                sf = state_file_for_target(tgt)
                if reset_breaker:
                    probe_loop.reset_circuit_breaker(state_path=sf)
                stop_event = threading.Event()
                hunt_id = f"hunt-{uuid.uuid4().hex[:8]}"
                rec = self._default_record(tgt)
                rec.update({
                    "active": True,
                    "state": "running_pass",
                    "item": clean_item,
                    "interval_s": eff_interval,
                    "max_passes": eff_max,
                    "started_at": _utc_now_iso(),
                })
                entry = _HuntEntry(tgt, stop_event, rec, sf)
                thread = threading.Thread(
                    target=self._loop,
                    args=(entry, hunt_id, tgt, clean_item, eff_interval, eff_max, stop_event),
                    daemon=True,
                    name=f"frugal-{hunt_id}",
                )
                entry.thread = thread
                self._hunts[tgt] = entry
                thread.start()

        return self.status()

    def _loop(
        self,
        entry: _HuntEntry,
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
        attempts = 0  # includes passes that errored, so max_passes always bounds the hunt
        final_state = "idle"
        stop_reason: str | None = None

        try:
            while not stop_event.is_set():
                with self._lock:
                    entry.state["state"] = "running_pass"
                    entry.state["next_pass_at"] = None

                args = [
                    "probe", "once",
                    "--target", target,
                    "--state-file", str(entry.state_file),
                ]
                if item:
                    args += ["--item", item]

                attempts += 1
                cooldown: int | None = None
                try:
                    outcome = cli_bridge.run_cli_killable(
                        args, tolerate_nonzero=True, slot_key=target
                    )
                except cli_bridge.CliKilled:
                    outcome = {"ok": False, "killed": True, "error": "Hunt stopped by operator."}
                    self._append_run(target, item, outcome)
                    stop_reason = "Stopped by operator."
                    self._emit_log(f"🛑 [{target}] Hunt stopped by operator.", hunt_id)
                    break
                except cli_bridge.CliError as exc:
                    err_msg = str(exc)
                    outcome = {"ok": False, "error": err_msg}
                    self._append_run(target, item, outcome)
                    with self._lock:
                        entry.state["last_error"] = err_msg
                    self._emit_log(f"✖ [{target}] Hunt pass error: {err_msg}", hunt_id)
                else:
                    self._append_run(target, item, outcome)
                    completed += 1
                    res = outcome.get("result") or {}
                    angle = (outcome.get("angle") or {}).get("angle_name")
                    last_item = res.get("item_id") or (outcome.get("state") or {}).get("last_item_id") or item
                    last_err = outcome.get("error") or res.get("error")
                    cb_open = bool(outcome.get("circuit_open"))
                    cb_reason = (outcome.get("state") or {}).get("circuit_reason") if cb_open else None
                    with self._lock:
                        entry.state["passes_completed"] = completed
                        entry.state["last_item_id"] = last_item
                        entry.state["last_angle"] = angle
                        entry.state["last_error"] = last_err
                        entry.state["circuit_open"] = cb_open
                        entry.state["circuit_reason"] = cb_reason

                    if res.get("blocked"):
                        final_state = "paused"
                        stop_reason = str(res.get("error") or "Scope blocked target.")
                        self._emit_log(f"✖ [{target}] Hunt paused (scope blocked): {stop_reason}", hunt_id)
                        break

                    if cb_open:
                        cb = probe_loop.get_circuit_breaker_status(
                            probe_loop.load_probe_state(entry.state_file)
                        )
                        if cb.get("manual_resume") or cb.get("state") == "PAUSED":
                            final_state = "paused"
                            stop_reason = str(cb.get("reason") or "Circuit breaker paused (manual resume required).")
                            self._emit_log(f"✖ [{target}] Hunt paused: {stop_reason}", hunt_id)
                            break
                        cooldown = max(1, int(cb.get("cooldown_remaining_s") or 10))

                if max_passes is not None and attempts >= max_passes:
                    stop_reason = f"Reached max_passes ({max_passes})."
                    self._emit_log(f"✓ [{target}] Hunt finished: {stop_reason}", hunt_id)
                    break

                if stop_event.is_set():
                    stop_reason = "Stopped by operator."
                    self._emit_log(f"🛑 [{target}] Hunt stopped by operator.", hunt_id)
                    break

                if cooldown is not None:
                    with self._lock:
                        entry.state["state"] = "cooling_down"
                        entry.state["next_pass_at"] = time.time() + cooldown
                    self._emit_log(
                        f"⏱ [{target}] Circuit breaker OPEN — cooling down {cooldown}s before HALF-OPEN recovery check.",
                        hunt_id,
                    )
                    if stop_event.wait(timeout=cooldown):
                        stop_reason = "Stopped by operator during cooldown."
                        self._emit_log(f"🛑 [{target}] Hunt stopped during cooldown.", hunt_id)
                        break
                    continue

                with self._lock:
                    entry.state["state"] = "waiting_interval"
                    entry.state["next_pass_at"] = time.time() + interval_s
                if stop_event.wait(timeout=interval_s):
                    stop_reason = "Stopped by operator."
                    self._emit_log(f"🛑 [{target}] Hunt stopped by operator.", hunt_id)
                    break
        finally:
            with self._lock:
                entry.state["active"] = False
                entry.state["state"] = final_state
                entry.state["next_pass_at"] = None
                if stop_reason is not None:
                    entry.state["stop_reason"] = stop_reason
                entry.thread = None

    def stop(self, target: str | None = None) -> dict[str, Any]:
        if target is not None:
            norm = probe_loop.normalize_probe_target(target)
            with self._lock:
                entry = self._hunts.get(norm)
                thread = entry.thread if entry else None
                if entry and entry.state["active"]:
                    entry.state["state"] = "stopping"
                stop_event = entry.stop_event if entry else None
            if stop_event is not None:
                stop_event.set()
            kill_result = cli_bridge.kill_active_pass(slot_key=norm)
            if thread is not None and thread.is_alive():
                thread.join(timeout=4.0)
            return {"ok": True, "status": self.status(), "kill_result": kill_result}

        with self._lock:
            entries = list(self._hunts.values())
            for entry in entries:
                if entry.state["active"]:
                    entry.state["state"] = "stopping"
                entry.stop_event.set()

        kill_result = cli_bridge.kill_active_pass()
        for entry in entries:
            if entry.thread is not None and entry.thread.is_alive():
                entry.thread.join(timeout=4.0)

        return {"ok": True, "status": self.status(), "kill_result": kill_result}

    def reset_breaker(self, target: str | None = None) -> dict[str, Any]:
        if target is not None:
            norm = probe_loop.normalize_probe_target(target)
            sf = state_file_for_target(norm)
            state = probe_loop.reset_circuit_breaker(state_path=sf)
            with self._lock:
                entry = self._hunts.get(norm)
                if entry:
                    entry.state["circuit_open"] = False
                    entry.state["circuit_reason"] = None
                    if not entry.state["active"] and entry.state["state"] == "paused":
                        entry.state["state"] = "idle"
            return state

        state = probe_loop.reset_circuit_breaker(state_path=config.PROBE_STATE_FILE)
        with self._lock:
            entries = list(self._hunts.values())
            for entry in entries:
                probe_loop.reset_circuit_breaker(state_path=entry.state_file)
                entry.state["circuit_open"] = False
                entry.state["circuit_reason"] = None
                if not entry.state["active"] and entry.state["state"] == "paused":
                    entry.state["state"] = "idle"
        return state


controller = HuntController()
