"""Unit and Textual Pilot tests for FRUGAL V1.4 real-time Textual TUI."""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

import scope
from cli.tui.commands import TuiContext
from cli.tui.textual_state import TelemetryEngine
from reporter import incident_ledger

try:
    import textual  # noqa: F401
    from textual.widgets import Input, ListView, RichLog, Static

    from cli.tui.textual_app import (
        DetailModal,
        FrugalTextualApp,
        apply_textual_tab_completion,
        match_textual_autocomplete,
        render_dual_oscilloscope,
    )

    HAS_TEXTUAL = True
except ImportError:
    HAS_TEXTUAL = False


def _make_ctx(tmp_path: Path) -> TuiContext:
    scope_path = tmp_path / "scope.json"
    pol = scope.default_policy()
    pol["allowlisted_urls"] = ["https://hbca.tech"]
    pol["max_rps"] = 5.0
    scope.save_scope(pol, scope_path=scope_path)

    ledger_path = tmp_path / "incidents.jsonl"
    incident_ledger.record_incidents(
        "https://hbca.tech",
        [
            {
                "tool_id": "web-baseline-headers",
                "vuln_class": "missing-hsts",
                "title": "Missing Strict-Transport-Security header",
                "severity": "high",
                "location": "https://hbca.tech/",
                "evidence": "HSTS absent",
            }
        ],
        ledger_path=ledger_path,
    )

    candidates_dir = tmp_path / "candidates"
    candidates_dir.mkdir(parents=True, exist_ok=True)
    verdicts_dir = tmp_path / "verdicts"
    verdicts_dir.mkdir(parents=True, exist_ok=True)
    approvals_dir = tmp_path / "approvals"
    approvals_dir.mkdir(parents=True, exist_ok=True)
    backups_dir = tmp_path / "backups"
    backups_dir.mkdir(parents=True, exist_ok=True)

    return TuiContext(
        scope_path=scope_path,
        ledger_path=ledger_path,
        probe_state_path=tmp_path / "probe_state.json",
        candidates_dir=candidates_dir,
        verdicts_dir=verdicts_dir,
        approvals_dir=approvals_dir,
        backups_dir=backups_dir,
        deploy_ledger_path=tmp_path / "version_ledger.jsonl",
    )


# --- Pure-Python TelemetryEngine unit tests (work even without Textual installed) ---


def test_engine_live_loads_scope_and_ledger(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    engine = TelemetryEngine(ctx, demo=False)

    assert engine.target_display == "https://hbca.tech"
    assert engine.rps_cap == 5.0
    assert len(engine.incidents) == 1
    assert engine.incidents[0]["severity"] == "high"
    counts = engine.severity_counts()
    assert counts["high"] == 1
    assert counts["open"] == 1
    assert counts["mitigated"] == 0
    assert len(engine.drain_events()) >= 2
    assert engine.drain_events() == []


def test_engine_demo_simulation_advances_swarm_and_igm(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    engine = TelemetryEngine(ctx, demo=True)

    assert engine.running is True
    assert len(engine.swarm_tools) == 5
    assert len(engine.latencies) == 60
    assert len(engine.igm.gates) == 4
    assert engine.severity_counts()["critical"] >= 1
    assert engine.severity_counts()["mitigated"] >= 1

    initial_probes = engine.probes_total
    seen_banners: set[str] = {engine.igm.banner}
    for _ in range(80):
        engine.step_tick()
        seen_banners.add(engine.igm.banner)

    assert engine.probes_total > initial_probes
    assert len(seen_banners) >= 4
    assert any("ALL 4 GATES PASSED" in b for b in seen_banners)
    assert len(engine.drain_events()) > 0


def test_engine_toggle_demo_roundtrip(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    engine = TelemetryEngine(ctx, demo=False)
    assert engine.demo is False
    assert engine.toggle_demo() is True
    assert engine.running is True
    assert len(engine.incidents) >= 5
    assert engine.toggle_demo(False) is False
    assert engine.running is False
    assert len(engine.incidents) == 1


# --- Textual UI + Pilot integration tests ---


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_dual_oscilloscope_braille_rendering() -> None:
    lines = render_dual_oscilloscope([120, 480, 1900, 3100, 420], [90, 320, 880, 640, 250], cols=36, rows=4)
    assert len(lines) == 4
    plain = [ln.plain for ln in lines]
    assert "3300ms" in plain[0]
    assert "1650ms" in plain[2]
    assert "0ms" in plain[-1]
    combined = "".join(plain)
    assert any(0x2800 <= ord(ch) <= 0x28FF for ch in combined)


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_autocomplete_includes_demo() -> None:
    matches = match_textual_autocomplete("/dem")
    assert matches[0][0] == "/demo"
    assert apply_textual_tab_completion("/dem") == "/demo "
    assert apply_textual_tab_completion("/demo o") == "/demo on "


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_app_layout_hotkeys_and_modals(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    app = FrugalTextualApp(ctx=ctx, demo=True)

    async def _run() -> None:
        async with app.run_test(size=(132, 40)) as pilot:
            await pilot.pause(0.1)

            # Verify all 4 panes, header, and command bar mounted and rendered content
            hdr_left = app.query_one("#hdr-left", Static).render()
            assert "FRUGAL V1.4" in str(hdr_left)
            assert "https://hbca.tech" in str(hdr_left)

            badges = str(app.query_one("#incident-badges", Static).render())
            assert "[CRIT:" in badges
            assert "[MITIGATED:" in badges

            arsenal = str(app.query_one("#arsenal-body", Static).render())
            assert "[1:AST]" in arsenal
            assert "Gate 1: POLICY" in arsenal
            assert "Gate 4: PERFORMANCE" in arsenal

            log = app.query_one("#event-log", RichLog)
            assert len(log.lines) >= 7

            # Press Enter on first incident -> opens DetailModal
            lv = app.query_one("#incident-list", ListView)
            lv.focus()
            await pilot.press("enter")
            await pilot.pause(0.05)
            assert isinstance(app.screen, DetailModal)

            # Escape closes modal
            await pilot.press("escape")
            await pilot.pause(0.05)
            assert not isinstance(app.screen, DetailModal)

            # Press `/` -> focuses input and opens autocomplete popup
            await pilot.press("slash")
            await pilot.pause(0.05)
            cmd_input = app.query_one("#cmd-input", Input)
            assert app.focused is cmd_input
            assert cmd_input.value == "/"
            popup = app.query_one("#autocomplete-popup", Static)
            assert popup.has_class("visible")

            # Type "he" + Tab -> completes "/help " -> Enter opens help modal
            await pilot.press("h", "e", "tab")
            await pilot.pause(0.05)
            assert cmd_input.value == "/help "
            await pilot.press("enter")
            await pilot.pause(0.2)
            assert isinstance(app.screen, DetailModal)
            await pilot.press("escape")
            await pilot.pause(0.05)

            # Press `u` advances IGM gate in demo mode
            prev_step = app.engine._igm_step_index
            await pilot.press("u")
            await pilot.pause(0.05)
            assert app.engine._igm_step_index != prev_step

            # Press `d` toggles demo mode off -> falls back to real 1-incident ledger
            await pilot.press("d")
            await pilot.pause(0.05)
            assert app.engine.demo is False
            assert len(app.engine.incidents) == 1

            # Press `q` exits cleanly
            await pilot.press("q")

    asyncio.run(_run())
    assert app.return_code == 0


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_app_live_probe_hotkey_o(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)

    def fake_executor(item_id, target, **kwargs):
        return {
            "ok": True,
            "blocked": False,
            "item_id": item_id,
            "target": target,
            "incidents": {"created": [], "updated": [], "reopened": []},
            "mitigated": [],
            "upgrade_requests": [],
            "health_events": [{"status_code": 200, "latency_ms": 145}],
        }

    ctx.probe_executor = fake_executor
    app = FrugalTextualApp(ctx=ctx, demo=False)

    async def _run() -> None:
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause(0.1)
            await pilot.press("o")
            await pilot.pause(0.35)
            assert app.engine.sweeps >= 1
            assert app.ctx.pass_outcomes["clean"] >= 1
            await pilot.press("q")

    asyncio.run(_run())
    assert app.return_code == 0


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_app_compact_terminal_does_not_crash(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    app = FrugalTextualApp(ctx=ctx, demo=True)

    async def _run() -> None:
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause(0.15)
            await pilot.press("q")

    asyncio.run(_run())
    assert app.return_code == 0
