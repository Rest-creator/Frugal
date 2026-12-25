"""Unit tests for Stage 3 grounded Hypotheses engine, API routes, and JSONL log rotation."""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai import agent_bridge, hypotheses  # noqa: E402
from api import events as api_events  # noqa: E402
from api import scout as api_scout  # noqa: E402
from reporter.jsonl_log import append_jsonl_rotated, tail_jsonl  # noqa: E402


def _seed_temp_evidence(tmp: Path) -> dict[str, Path]:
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
    ledger_path = tmp / "incidents.jsonl"
    ledger_path.write_text(
        json.dumps(
            {
                "incident_id": "INC-001",
                "target": "https://app.example.test",
                "vuln_class": "missing_hsts",
                "severity": "medium",
                "title": "Missing HSTS header",
                "tool_id": "web-headers-tls",
                "location": "https://app.example.test/",
                "affected_paths": ["/", "/login"],
                "evidence": {"snippet": "Strict-Transport-Security absent"},
                "status": "open",
            }
        )
        + "\n"
    )
    tool_events_path = tmp / "tool_events.jsonl"
    tool_events_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "run_id": "run-123",
                        "ts": 100.0,
                        "kind": "fact_discovered",
                        "fact_type": "surface",
                        "tool_id": "http_endpoint_enum",
                        "summary": "https://app.example.test/api/v1/health",
                        "raw_ref": None,
                    }
                ),
                json.dumps(
                    {
                        "run_id": "run-123",
                        "ts": 101.0,
                        "kind": "fact_discovered",
                        "fact_type": "finding",
                        "tool_id": "web-headers-tls",
                        "summary": "Missing HSTS header",
                        "raw_ref": "tool_events.jsonl#run=run-123&tool=web-headers-tls&line=4",
                    }
                ),
            ]
        )
        + "\n"
    )
    candidates_dir = tmp / "candidates"
    candidates_dir.mkdir()
    (candidates_dir / "UPGRADE_REQUEST-abc123.json").write_text(
        json.dumps(
            {
                "request_id": "UPGRADE_REQUEST-abc123",
                "arsenal_item_id": "web-auth-surface-low-and-slow",
                "friction_type": "rate_limited",
                "evidence_summary": "HTTP 429 on /login",
                "status": "open",
            }
        )
    )
    probe_state_path = tmp / "probe_state.json"
    probe_state_path.write_text(json.dumps({"last_target": "https://app.example.test"}))
    hyp_path = tmp / "hypotheses.json"
    return {
        "scope_path": scope_path,
        "ledger_path": ledger_path,
        "tool_events_path": tool_events_path,
        "candidates_dir": candidates_dir,
        "probe_state_path": probe_state_path,
        "hypotheses_path": hyp_path,
    }


def test_build_hypothesis_context_packet_collects_real_slices(tmp_path: Path) -> None:
    paths = _seed_temp_evidence(tmp_path)
    packet = hypotheses.build_hypothesis_context_packet(
        scope_path=paths["scope_path"],
        ledger_path=paths["ledger_path"],
        tool_events_path=paths["tool_events_path"],
        candidates_dir=paths["candidates_dir"],
        probe_state_path=paths["probe_state_path"],
    )
    assert packet["target"] == "https://app.example.test"
    assert packet["run_id"] == "run-123"
    assert len(packet["open_incidents"]) == 1
    assert packet["open_incidents"][0]["incident_id"].startswith("INC-")
    assert packet["open_incidents"][0]["vuln_class"] == "missing_hsts"
    assert "https://app.example.test/api/v1/health" in packet["discovered_surfaces"]
    assert len(packet["recent_facts"]) == 2
    assert len(packet["open_friction_signals"]) == 1
    assert any(a["id"] == "web-baseline-headers" for a in packet["available_arsenal"])


def test_parse_and_validate_hypotheses_filters_hallucinations() -> None:
    fenced = """```json
    [
      {
        "title": "Re-verify headers on discovered API health endpoint",
        "rationale": "Missing HSTS on root suggests API endpoints may also omit headers.",
        "evidence_refs": ["INC-001", "tool_events.jsonl#run=run-123&tool=web-headers-tls&line=4"],
        "probe_spec": {
          "item_id": "web-baseline-headers",
          "target": "https://app.example.test/api/v1/health",
          "args": {"concurrency": 1, "nested": {"drop": true}}
        }
      },
      {
        "title": "Use imaginary scanner",
        "rationale": "Should be rejected.",
        "evidence_refs": [],
        "probe_spec": {
          "item_id": "nonexistent-magic-tool",
          "target": "https://app.example.test"
        }
      }
    ]
    ```"""
    valid, warnings = hypotheses.parse_and_validate_hypotheses(
        fenced,
        allowed_item_ids={"web-baseline-headers", "http_endpoint_enum"},
        default_target="https://app.example.test",
    )
    assert len(valid) == 1
    assert valid[0]["id"].startswith("HYP-")
    assert valid[0]["probe_spec"]["item_id"] == "web-baseline-headers"
    assert valid[0]["probe_spec"]["args"] == {"concurrency": 1}
    assert any("nonexistent-magic-tool" in w for w in warnings)

    with pytest.raises(ValueError):
        hypotheses.parse_and_validate_hypotheses(
            "not json at all",
            allowed_item_ids={"web-baseline-headers"},
            default_target="https://app.example.test",
        )


def test_scout_hypothesis_routes_generate_and_fail_closed_dispatch(tmp_path: Path) -> None:
    paths = _seed_temp_evidence(tmp_path)
    runs_path = tmp_path / "probe_runs.jsonl"

    fake_agent_resp = agent_bridge.AgentResult(
        ok=True,
        agent="claude",
        text=json.dumps(
            [
                {
                    "title": "Audit headers on login",
                    "rationale": "Observed 429 and missing HSTS.",
                    "evidence_refs": ["INC-001", "UPGRADE_REQUEST-abc123"],
                    "probe_spec": {
                        "item_id": "web-baseline-headers",
                        "target": "https://app.example.test/login",
                        "args": {},
                    },
                }
            ]
        ),
        elapsed_s=0.4,
    )

    with (
        patch.object(api_scout.config, "SCOPE_FILE", paths["scope_path"]),
        patch.object(api_scout.config, "INCIDENTS_LEDGER_FILE", paths["ledger_path"]),
        patch.object(api_scout.config, "TOOL_EVENTS_FILE", paths["tool_events_path"]),
        patch.object(api_scout.config, "CANDIDATES_DIR", paths["candidates_dir"]),
        patch.object(api_scout.config, "PROBE_STATE_FILE", paths["probe_state_path"]),
        patch.object(api_scout.config, "HYPOTHESES_FILE", paths["hypotheses_path"]),
        patch.object(api_scout, "PROBE_RUNS_FILE", runs_path),
        patch.object(api_scout.hypotheses_mod.config, "HYPOTHESES_FILE", paths["hypotheses_path"]),
        patch.object(api_scout.scope_mod.config, "SCOPE_FILE", paths["scope_path"]),
    ):
        # Mock invoke_local_agent and ensure generate works cleanly
        with patch.object(agent_bridge, "invoke_local_agent", return_value=fake_agent_resp):
            # Call generate_hypotheses directly via the route (pass explicit temp paths via helper)
            orig_gen = hypotheses.generate_hypotheses
            with patch.object(
                api_scout.hypotheses_mod,
                "generate_hypotheses",
                side_effect=lambda **kw: orig_gen(
                    **kw,
                    hypotheses_path=paths["hypotheses_path"],
                    scope_path=paths["scope_path"],
                    ledger_path=paths["ledger_path"],
                    tool_events_path=paths["tool_events_path"],
                    candidates_dir=paths["candidates_dir"],
                    probe_state_path=paths["probe_state_path"],
                ),
            ):
                gen = api_scout.generate_hypotheses(api_scout.HypothesisGenerateRequest(agent="claude"))
        assert gen["ok"] is True
        assert len(gen["hypotheses"]) == 1
        hyp_id = gen["hypotheses"][0]["id"]

        # GET returns stored hypotheses + installed agents
        orig_pkt = hypotheses.build_hypothesis_context_packet
        orig_load = hypotheses.load_hypotheses_store
        with (
            patch.object(
                api_scout.hypotheses_mod,
                "load_hypotheses_store",
                side_effect=lambda: orig_load(paths["hypotheses_path"]),
            ),
            patch.object(
                api_scout.hypotheses_mod,
                "build_hypothesis_context_packet",
                side_effect=lambda **kw: orig_pkt(
                    **kw,
                    scope_path=paths["scope_path"],
                    ledger_path=paths["ledger_path"],
                    tool_events_path=paths["tool_events_path"],
                    candidates_dir=paths["candidates_dir"],
                    probe_state_path=paths["probe_state_path"],
                ),
            ),
        ):
            fetched = api_scout.get_hypotheses()
        assert len(fetched["hypotheses"]) == 1
        assert isinstance(fetched["installed_agents"], list)

        # In-scope dispatch invokes run_cli_killable with exact item & target
        orig_find = hypotheses.find_hypothesis
        orig_upd = hypotheses.update_hypothesis_status
        with (
            patch.object(
                api_scout.hypotheses_mod,
                "find_hypothesis",
                side_effect=lambda hid: orig_find(hid, paths["hypotheses_path"]),
            ),
            patch.object(
                api_scout.hypotheses_mod,
                "update_hypothesis_status",
                side_effect=lambda hid, **kw: orig_upd(hid, path=paths["hypotheses_path"], **kw),
            ),
            patch.object(
                api_scout,
                "run_cli_killable",
                return_value={"ok": True, "tool_events_run_id": "run-xyz"},
            ) as mock_cli,
        ):
            res = api_scout.run_hypothesis(hyp_id)
        assert res["ok"] is True
        mock_cli.assert_called_once_with(
            ["probe", "once", "--target", "https://app.example.test/login", "--item", "web-baseline-headers"],
            tolerate_nonzero=True,
            slot_key="https://app.example.test/login",
        )
        assert orig_find(hyp_id, paths["hypotheses_path"])["status"] == "completed"
        assert len(tail_jsonl(runs_path, limit=10)) == 1

        # Tamper stored hypothesis to an out-of-scope target -> MUST fail closed with 403
        store = orig_load(paths["hypotheses_path"])
        store["hypotheses"][0]["probe_spec"]["target"] = "https://evil.example.org/admin"
        hypotheses.save_hypotheses_store(store, paths["hypotheses_path"])
        with (
            patch.object(
                api_scout.hypotheses_mod,
                "find_hypothesis",
                side_effect=lambda hid: orig_find(hid, paths["hypotheses_path"]),
            ),
            patch.object(api_scout, "run_cli_killable") as mock_cli_blocked,
        ):
            with pytest.raises(HTTPException) as exc_info:
                api_scout.run_hypothesis(hyp_id)
        assert exc_info.value.status_code == 403
        mock_cli_blocked.assert_not_called()

        # Agent failure propagates cleanly as 502
        with patch.object(
            agent_bridge,
            "invoke_local_agent",
            return_value=agent_bridge.AgentResult(ok=False, agent="claude", text="", error="CLI missing"),
        ):
            orig_gen = hypotheses.generate_hypotheses
            with patch.object(
                api_scout.hypotheses_mod,
                "generate_hypotheses",
                side_effect=lambda **kw: orig_gen(
                    **kw,
                    hypotheses_path=paths["hypotheses_path"],
                    scope_path=paths["scope_path"],
                    ledger_path=paths["ledger_path"],
                    tool_events_path=paths["tool_events_path"],
                    candidates_dir=paths["candidates_dir"],
                    probe_state_path=paths["probe_state_path"],
                ),
            ):
                with pytest.raises(HTTPException) as err_502:
                    api_scout.generate_hypotheses()
        assert err_502.value.status_code == 502


def test_append_jsonl_rotated_and_tail_jsonl(tmp_path: Path) -> None:
    log_path = tmp_path / "tool_events.jsonl"
    rotations = 0
    for i in range(40):
        if append_jsonl_rotated(
            log_path,
            {"run_id": f"r{i // 10}", "seq": i, "pad": "x" * 60},
            max_bytes=400,
            backup_count=2,
        ):
            rotations += 1

    assert rotations >= 2
    assert log_path.exists()
    assert (tmp_path / "tool_events.jsonl.1").exists()
    assert (tmp_path / "tool_events.jsonl.2").exists()
    assert not (tmp_path / "tool_events.jsonl.3").exists()

    latest = tail_jsonl(log_path, limit=3)
    assert [r["seq"] for r in latest] == [37, 38, 39]

    # Verify predicate fallback checks .1 when a just-rotated run isn't in the active file
    all_in_active = {r["run_id"] for r in tail_jsonl(log_path, limit=100)}
    backup_records = tail_jsonl(tmp_path / "tool_events.jsonl.1", limit=100)
    backup_only = next(
        (r["run_id"] for r in backup_records if r["run_id"] not in all_in_active),
        None,
    )
    if backup_only is not None:
        recovered = tail_jsonl(log_path, limit=50, predicate=lambda r: r.get("run_id") == backup_only)
        assert recovered and all(r["run_id"] == backup_only for r in recovered)


def test_tail_state_survives_file_rotation(tmp_path: Path) -> None:
    log_path = tmp_path / "events.jsonl"
    log_path.write_text(json.dumps({"seq": 0}) + "\n", encoding="utf-8")

    tailer = api_events._TailState(log_path)
    assert tailer.read_new_lines() == []

    # Append a normal line before rotation
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"seq": 1}) + "\n")
    lines1 = tailer.read_new_lines()
    assert [json.loads(l)["seq"] for l in lines1] == [1]

    # Rotate: move current file aside and write a brand-new smaller file (new inode)
    rotated_path = tmp_path / "events.jsonl.1"
    os.replace(log_path, rotated_path)
    log_path.write_text(
        json.dumps({"seq": 2}) + "\n" + json.dumps({"seq": 3}) + "\n",
        encoding="utf-8",
    )
    lines2 = tailer.read_new_lines()
    assert [json.loads(l)["seq"] for l in lines2] == [2, 3]
