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
    assert len(tools) == 8
    by_id = {t["id"]: t for t in tools}

    # Native tools are always ready
    assert by_id["web-headers-tls"]["available"] is True
    assert by_id["web-headers-tls"]["runtime"] == "native"
    assert "web-baseline-headers" in by_id["web-headers-tls"]["linked_arsenal_ids"]

    # Docker tools reflect image availability accurately
    assert by_id["trivy"]["available"] is True
    assert by_id["nuclei"]["available"] is False
    assert by_id["nuclei"]["pull_cmd"] == "docker pull projectdiscovery/nuclei:latest"
    assert len(payload["arsenal"]) >= 4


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
