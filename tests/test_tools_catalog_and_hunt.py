"""Unit tests for Scout's Cyber Tools catalog, Continuous Hunt controller, and breaker reset."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api import hunt as api_hunt  # noqa: E402
from api import scout as api_scout  # noqa: E402
from reporter.jsonl_log import tail_jsonl  # noqa: E402


def _write_scope(tmp: Path) -> Path:
    scope_path = tmp / "scope.json"
    scope_path.write_text(
        json.dumps(
            {
                "allowlisted_hosts": ["app.example.test"],
                "allowlisted_urls": ["https://app.example.test"],
                "allowlisted_cidrs": [],
                "blocked_cidrs": ["169.254.0.0/16", "fe80::/10", "0.0.0.0/8"],
                "max_rps": 3.0,
                "max_concurrency": 2,
                "max_duration_s": 30,
            }
        )
    )
    return scope_path


def test_list_tools_returns_all_eight_tools_and_docker_readiness() -> None:
    api_scout._tools_cache["ts"] = 0.0
    api_scout._tools_cache["payload"] = None

    def fake_img(image: str) -> tuple[bool, str]:
        if "trivy" in image:
            return True, image
        return False, f"Docker image '{image}' is not pulled locally."

    with (
        patch.object(api_scout.sandbox_runner, "docker_available", return_value=(True, "docker 29.10")),
        patch.object(api_scout.sandbox_runner, "image_available", side_effect=fake_img),
    ):
        payload = api_scout.list_tools(refresh=True)

    assert payload["docker"]["available"] is True
    tools = payload["tools"]
    assert len(tools) == 17
    by_id = {t["id"]: t for t in tools}

    # Native tools are always ready
    assert by_id["web-headers-tls"]["available"] is True
    assert by_id["web-headers-tls"]["runtime"] == "native"
    assert "web-baseline-headers" in by_id["web-headers-tls"]["linked_arsenal_ids"]

    # Docker tools reflect image availability accurately
    assert by_id["trivy"]["available"] is True
    assert by_id["nuclei"]["available"] is False
    assert by_id["nuclei"]["pull_cmd"] == "docker pull projectdiscovery/nuclei:latest"
    assert "web-nuclei-exposures-and-cves" in by_id["nuclei"]["linked_arsenal_ids"]
    for new_tid in (
        "katana", "ffuf", "testssl", "naabu", "zap", "gitleaks", "trivy", "semgrep",
        "grype", "checkov", "hadolint", "trufflehog",
    ):
        assert new_tid in by_id
        assert by_id[new_tid]["runtime"] == "docker"
        assert by_id[new_tid]["linked_arsenal_ids"]
    # Image-present-but-unverified tools report the honest "present" tri-state,
    # not "ready" — only a sandbox smoke test flips them to "verified".
    assert by_id["trivy"]["smoke_status"] == "present"
    assert by_id["web-headers-tls"]["smoke_status"] == "native"
    assert len(payload["arsenal"]) >= 15


def test_hunt_controller_fails_closed_on_out_of_scope_target(tmp_path: Path) -> None:
    scope_path = _write_scope(tmp_path)
    ctrl = api_hunt.HuntController()
    with patch.object(api_hunt.config, "SCOPE_FILE", scope_path):
        with pytest.raises(PermissionError, match="SCOPE BLOCKED"):
            ctrl.start(target="https://evil.example.org")
    assert ctrl.is_active() is False


def test_hunt_controller_runs_multiple_passes_and_guards_overlap(tmp_path: Path) -> None:
    scope_path = _write_scope(tmp_path)
    runs_path = tmp_path / "probe_runs.jsonl"
    events_path = tmp_path / "tool_events.jsonl"
    state_path = tmp_path / "probe_state.json"

    calls: list[list[str]] = []

    def fake_cli(args: list[str], **_kw):
        calls.append(args)
        return {
            "ok": True,
            "circuit_open": False,
            "result": {"item_id": "web-baseline-headers"},
            "angle": {"angle_name": f"angle-{len(calls)}"},
            "state": {"last_item_id": "web-baseline-headers"},
        }

    ctrl = api_hunt.HuntController()
    with (
        patch.object(api_hunt.config, "SCOPE_FILE", scope_path),
        patch.object(api_hunt.config, "PROBE_RUNS_FILE", runs_path),
        patch.object(api_hunt.config, "TOOL_EVENTS_FILE", events_path),
        patch.object(api_hunt.config, "PROBE_STATE_FILE", state_path),
        patch.object(api_hunt.cli_bridge, "run_cli_killable", side_effect=fake_cli),
    ):
        # Set interval to 3s minimum; stop wait short so test completes in <1s
        orig_start = ctrl.start
        with patch.object(api_hunt.threading.Event, "wait", return_value=False):
            started = orig_start(target="https://app.example.test", interval_s=3, max_passes=2)
            assert started["active"] is True

            # Wait for daemon thread to finish both passes
            deadline = time.monotonic() + 5.0
            while ctrl.is_active() and time.monotonic() < deadline:
                time.sleep(0.05)

    st = ctrl.status()
    assert st["active"] is False
    assert st["passes_completed"] == 2
    assert len(calls) == 2
    assert len(tail_jsonl(runs_path, limit=10)) == 2
    assert len(tail_jsonl(events_path, limit=10)) >= 2

    # Overlap guard on probe_once
    with patch.object(api_scout.hunt.controller, "is_active", return_value=True):
        with pytest.raises(HTTPException) as exc:
            api_scout.probe_once(target="https://app.example.test")
        assert exc.value.status_code == 409


def test_hunt_controller_stop_interrupts_and_kills(tmp_path: Path) -> None:
    scope_path = _write_scope(tmp_path)
    events_path = tmp_path / "tool_events.jsonl"
    runs_path = tmp_path / "probe_runs.jsonl"

    ctrl = api_hunt.HuntController()
    with (
        patch.object(api_hunt.config, "SCOPE_FILE", scope_path),
        patch.object(api_hunt.config, "PROBE_RUNS_FILE", runs_path),
        patch.object(api_hunt.config, "TOOL_EVENTS_FILE", events_path),
        patch.object(
            api_hunt.cli_bridge,
            "run_cli_killable",
            return_value={"ok": True, "circuit_open": False, "result": {}, "angle": {}},
        ),
        patch.object(
            api_hunt.cli_bridge,
            "kill_active_pass",
            return_value={"ok": True, "was_running": False, "containers_removed": 0},
        ) as mock_kill,
    ):
        ctrl.start(target="https://app.example.test", interval_s=60)
        time.sleep(0.15)
        res = ctrl.stop()

    assert res["ok"] is True
    assert res["status"]["active"] is False
    mock_kill.assert_called_once()


def test_probe_reset_breaker_clears_tripped_state(tmp_path: Path) -> None:
    state_path = tmp_path / "probe_state.json"
    state_path.write_text(
        json.dumps(
            {
                "pass_count": 3,
                "circuit_open": True,
                "circuit_reason": "latency spike",
                "circuit_manual_resume": True,
            }
        )
    )
    with (
        patch.object(api_scout.config, "PROBE_STATE_FILE", state_path),
        patch.object(api_scout, "_call", return_value={"open_upgrade_requests": []}),
    ):
        st = api_scout.probe_reset_breaker()
    assert st["circuit_open"] is False
    assert st["circuit_manual_resume"] is False
    assert st["circuit_reason"] is None


def test_compact_probe_outcome_strips_bloat_and_preserves_summary() -> None:
    from reporter.jsonl_log import compact_probe_outcome

    raw = {
        "ok": True,
        "circuit_open": False,
        "tool_events_run_id": "abc123",
        "angle": {"angle_name": "baseline-fast", "headers": {"User-Agent": "x"}},
        "result": {
            "item_id": "web-baseline-headers",
            "target": "https://app.example.test",
            "blocked": False,
            "surfaces": ["/", "/login"],
            "incidents": {"created": ["INC-1"], "updated": ["INC-2", "INC-3"]},
            "upgrade_requests": [{"request_id": "UPG-1"}],
        },
        "state": {
            "pass_count": 7,
            "last_item_id": "web-baseline-headers",
            "last_angle": "baseline-fast",
            "last_target": "https://app.example.test",
            "circuit_open": False,
            "audit_events": [{"at": "x", "event": "y", "detail": "z"}] * 50,
            "recent_latencies": [100] * 60,
        },
    }
    actual_item, angle_name, compact = compact_probe_outcome(raw)
    assert actual_item == "web-baseline-headers"
    assert angle_name == "baseline-fast"
    assert "audit_events" not in compact["state"]
    assert "recent_latencies" not in compact["state"]
    assert compact["result"]["surfaces_count"] == 2
    assert compact["result"]["incidents_created"] == 1
    assert compact["result"]["incidents_updated"] == 2
    assert compact["result"]["upgrades_count"] == 1
    assert compact["state"]["pass_count"] == 7


def test_auto_rotate_skips_unpulled_docker_images(tmp_path: Path) -> None:
    from orchestrator import probe_loop
    from sandbox import runner as sandbox_runner

    scope_path = _write_scope(tmp_path)
    state_path = tmp_path / "probe_state.json"
    ledger_path = tmp_path / "incidents.jsonl"

    fake_items = [
        {"id": "nuclei-item", "kind": "profile", "target_types": ["url"], "data": {"tool_id": "nuclei"}},
        {"id": "headers-item", "kind": "profile", "target_types": ["url"], "data": {"tool_id": "web-headers-tls"}},
    ]
    fired: list[str] = []

    def fake_exec(item_id: str, target: str, **_kw):
        fired.append(item_id)
        return {"ok": True, "item_id": item_id, "target": target, "health_events": []}

    with (
        patch.object(probe_loop.arsenal_registry, "list_arsenal", return_value=fake_items),
        patch.object(sandbox_runner, "image_available", return_value=(False, "missing")),
        patch.object(probe_loop.adversarial_runner, "execute_arsenal_item", side_effect=fake_exec),
    ):
        probe_loop.run_probe_pass(
            target="https://app.example.test",
            state_path=state_path,
            scope_path=scope_path,
            ledger_path=ledger_path,
        )

    assert fired == ["headers-item"]


def test_multi_system_concurrent_hunt_and_targeted_stop(tmp_path: Path) -> None:
    import threading

    scope_path = tmp_path / "scope.json"
    scope_path.write_text(
        json.dumps(
            {
                "allowlisted_hosts": ["app1.example.test", "app2.example.test"],
                "allowlisted_urls": ["https://app1.example.test", "https://app2.example.test"],
                "allowlisted_cidrs": [],
                "blocked_cidrs": ["169.254.0.0/16", "fe80::/10", "0.0.0.0/8"],
                "max_rps": 3.0,
                "max_concurrency": 2,
                "max_duration_s": 30,
            }
        )
    )
    runs_path = tmp_path / "probe_runs.jsonl"
    events_path = tmp_path / "tool_events.jsonl"
    base_state = tmp_path / "probe_state.json"

    seen_calls: list[tuple[str, str]] = []
    calls_lock = threading.Lock()
    entered_both = threading.Event()
    release_all = threading.Event()

    def fake_cli(args: list[str], *, slot_key: str = "default", **_kw):
        sf_idx = args.index("--state-file") + 1
        with calls_lock:
            seen_calls.append((slot_key, args[sf_idx]))
            if len(seen_calls) >= 2:
                entered_both.set()
        release_all.wait(timeout=2.0)
        return {
            "ok": True,
            "circuit_open": False,
            "result": {"item_id": "web-baseline-headers", "target": slot_key},
            "angle": {"angle_name": "baseline-fast"},
            "state": {"last_item_id": "web-baseline-headers"},
        }

    ctrl = api_hunt.HuntController()
    with (
        patch.object(api_hunt.config, "SCOPE_FILE", scope_path),
        patch.object(api_hunt.config, "PROBE_RUNS_FILE", runs_path),
        patch.object(api_hunt.config, "TOOL_EVENTS_FILE", events_path),
        patch.object(api_hunt.config, "PROBE_STATE_FILE", base_state),
        patch.object(api_hunt.cli_bridge, "run_cli_killable", side_effect=fake_cli),
        patch.object(
            api_hunt.cli_bridge,
            "kill_active_pass",
            return_value={"ok": True, "was_running": False, "stopped_count": 0, "containers_removed": 0},
        ) as mock_kill,
    ):
        # Fail-closed batch validation: one out-of-scope target rejects the whole batch
        with pytest.raises(PermissionError, match="SCOPE BLOCKED"):
            ctrl.start(targets=["https://app1.example.test", "https://evil.example.org"])
        assert ctrl.is_active() is False

        # Start all authorized targets concurrently
        started = ctrl.start(all_targets=True, interval_s=60, max_passes=2)
        assert started["active_count"] == 2
        assert entered_both.wait(timeout=2.0) is True
        # Distinct state files & distinct slot keys per target
        assert len({s for s, _ in seen_calls}) == 2
        assert len({f for _, f in seen_calls}) == 2

        # Stop ONLY app1; app2 stays active
        ctrl.stop(target="https://app1.example.test")
        mock_kill.assert_called_with(slot_key="https://app1.example.test")
        release_all.set()

        # Verify per-target overlap guard: app2 blocked (409), unrelated host allowed past guard
        with (
            patch.object(api_scout.hunt, "controller", ctrl),
            patch.object(api_scout, "run_cli_killable", return_value={"ok": True}),
            patch.object(api_scout, "_append_probe_run"),
        ):
            with pytest.raises(HTTPException) as exc:
                api_scout.probe_once(target="https://app2.example.test")
            assert exc.value.status_code == 409
            ok_other = api_scout.probe_once(target="https://app1.example.test")
            assert ok_other["ok"] is True

        # Clean up app2
        ctrl.stop()
        assert ctrl.is_active() is False


def test_incident_ledger_concurrent_writes_are_race_free(tmp_path: Path) -> None:
    import threading
    from reporter import incident_ledger

    ledger = tmp_path / "incidents.jsonl"
    errors: list[Exception] = []

    def writer(idx: int) -> None:
        try:
            for j in range(5):
                incident_ledger.record_incidents(
                    f"https://app{idx}.example.test",
                    [
                        {
                            "vuln_class": f"rule_{j}",
                            "severity": "medium",
                            "title": f"Finding {idx}-{j}",
                            "location": "/",
                            "tool_id": "web-headers-tls",
                        }
                    ],
                    ledger_path=ledger,
                )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert errors == []
    records = incident_ledger.query_incidents(ledger_path=ledger)
    assert len(records) == 20


@pytest.mark.parametrize("failure", ["cli_error", "circuit_open"])
def test_hunt_max_passes_bounds_failing_passes(tmp_path: Path, failure: str) -> None:
    calls: list[int] = []

    def failing_cli(_args: list[str], **_kw):
        calls.append(1)
        if failure == "cli_error":
            raise api_hunt.cli_bridge.CliError(1, "", "simulated")
        return {"ok": False, "circuit_open": True, "result": {}, "state": {}}

    ctrl = api_hunt.HuntController()
    with (
        patch.object(api_hunt.config, "SCOPE_FILE", _write_scope(tmp_path)),
        patch.object(api_hunt.config, "PROBE_RUNS_FILE", tmp_path / "runs.jsonl"),
        patch.object(api_hunt.config, "TOOL_EVENTS_FILE", tmp_path / "events.jsonl"),
        patch.object(api_hunt.config, "PROBE_STATE_FILE", tmp_path / "state.json"),
        patch.object(api_hunt.cli_bridge, "run_cli_killable", side_effect=failing_cli),
        patch.object(api_hunt.threading.Event, "wait", lambda self, timeout=None: len(calls) > 10),
    ):
        ctrl._hunts.clear()
        entry = api_hunt._HuntEntry(
            "https://app.example.test", api_hunt.threading.Event(), ctrl._default_record(), tmp_path / "state.json"
        )
        ctrl._loop(entry, "hunt-test", "https://app.example.test", None, 3, 2, entry.stop_event)

    assert len(calls) == 2
    assert entry.state["active"] is False
    assert entry.state["stop_reason"] == "Reached max_passes (2)."
