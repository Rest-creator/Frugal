"""Unit and Textual Pilot tests for FRUGAL V1.4 live-only Textual TUI."""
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
from arsenal import registry as arsenal_registry
from cli.tui.commands import TuiContext
from cli.tui.textual_state import LiveTelemetryEngine
from reporter import incident_ledger

try:
    import textual  # noqa: F401
    from textual.widgets import Input, ListView, RichLog, Static

    from cli.tui.textual_app import (
        DetailModal,
        FrugalTextualApp,
        apply_textual_tab_completion,
        match_textual_autocomplete,
        render_latency_oscilloscope,
    )

    HAS_TEXTUAL = True
except ImportError:
    HAS_TEXTUAL = False


def _make_empty_ctx(tmp_path: Path) -> TuiContext:
    candidates_dir = tmp_path / "candidates"
    candidates_dir.mkdir(parents=True, exist_ok=True)
    verdicts_dir = tmp_path / "verdicts"
    verdicts_dir.mkdir(parents=True, exist_ok=True)
    approvals_dir = tmp_path / "approvals"
    approvals_dir.mkdir(parents=True, exist_ok=True)
    backups_dir = tmp_path / "backups"
    backups_dir.mkdir(parents=True, exist_ok=True)
    return TuiContext(
        scope_path=tmp_path / "scope.json",
        ledger_path=tmp_path / "incidents.jsonl",
        probe_state_path=tmp_path / "probe_state.json",
        orchestrator_state_path=tmp_path / "orch_state.json",
        candidates_dir=candidates_dir,
        verdicts_dir=verdicts_dir,
        approvals_dir=approvals_dir,
        backups_dir=backups_dir,
        deploy_ledger_path=tmp_path / "version_ledger.jsonl",
        arsenal_live_dir=tmp_path / "arsenal_live",
    )


def _make_configured_ctx(tmp_path: Path, target_url: str = "http://10.211.55.10:8080") -> TuiContext:
    ctx = _make_empty_ctx(tmp_path)
    pol = scope.default_policy()
    pol["allowlisted_urls"] = [target_url]
    pol["max_rps"] = 5.0
    scope.save_scope(pol, scope_path=ctx.scope_path)
    return ctx


# --- Static guard: zero mock/demo data in live TUI entry points ---


def test_zero_mock_or_demo_references_in_tui_entrypoints() -> None:
    forbidden = ("DEMO_INCIDENTS", "toggle_demo", "_seed_demo_state", "--demo", "hbca.tech", "(-_•)")
    targets = (
        ROOT / "cli" / "tui" / "textual_state.py",
        ROOT / "cli" / "tui" / "textual_app.py",
        ROOT / "cli" / "tui" / "__init__.py",
        ROOT / "cli" / "main.py",
    )
    for path in targets:
        text = path.read_text()
        for token in forbidden:
            assert token not in text, f"Forbidden mock/hardcoded token '{token}' found in {path}"


def test_textual_css_uses_transparent_terminal_background() -> None:
    css = (ROOT / "cli" / "tui" / "textual_app.tcss").read_text()
    assert "#000000" not in css
    assert "background: ansi_default;" in css
    assert "background: transparent;" in css


# --- Pure-Python LiveTelemetryEngine unit tests (work without Textual) ---


def test_engine_empty_fail_closed_state_is_honest(tmp_path: Path) -> None:
    ctx = _make_empty_ctx(tmp_path)
    engine = LiveTelemetryEngine(ctx)

    assert engine.scope_status == "UNCONFIGURED"
    assert engine.target_display == "UNCONFIGURED"
    assert engine.incidents == []
    assert engine.rolling_latencies() == []
    assert engine.avg_latency_ms() is None
    assert engine.measured_rps() == 0.0
    assert engine.probes_total == 0
    assert engine.sweeps == 0
    assert engine.igm.request_id == ""
    assert "No pending upgrade" in engine.igm.banner
    assert engine.last_deploy is None
    assert len(engine.tool_states) == len(arsenal_registry.list_arsenal(live_dir=ctx.arsenal_live_dir))
    assert all(st.status == "PENDING" for st in engine.tool_states.values())


def test_engine_thread_safe_telemetry_and_error_capture(tmp_path: Path) -> None:
    ctx = _make_configured_ctx(tmp_path)
    engine = LiveTelemetryEngine(ctx)
    assert engine.scope_status == "OK"
    assert engine.target_display == "http://10.211.55.10:8080"

    # Simulate real tool start -> health -> sandbox error via thread-safe queue
    engine.push_telemetry({
        "kind": "tool_start",
        "item_id": "http_endpoint_enum",
        "sub_item_id": "http_endpoint_enum",
        "target": "http://10.211.55.10:8080",
        "step": "probe",
        "angle": "baseline-fast",
    })
    engine.step_tick()
    assert engine.tool_states["http_endpoint_enum"].status == "EXECUTING"
    phase, detail, tone, _elapsed = engine.status_widget_state()
    assert phase == "SWARM PROBING" and "http_endpoint_enum" in detail and tone == "probe"

    engine.push_telemetry({
        "kind": "health",
        "item_id": "http_endpoint_enum",
        "latency_ms": 215,
        "status_code": 200,
        "url": "http://10.211.55.10:8080/",
    })
    engine.push_telemetry({
        "kind": "tool_done",
        "item_id": "http_endpoint_enum",
        "sub_item_id": "http_endpoint_enum",
        "target": "http://10.211.55.10:8080",
        "ok": False,
        "elapsed_ms": 215,
        "findings": 0,
        "error": "Traceback (most recent call last):\n  File '/sandbox/script.py', line 95\nConnectionRefusedError: refused",
    })
    engine.step_tick()

    assert engine.tool_states["http_endpoint_enum"].status == "ERROR"
    assert engine.rolling_latencies() == [215]
    assert engine.avg_latency_ms() == 215
    assert engine.probes_total == 1
    assert engine.probes_pass == 1
    assert len(engine.error_details) == 1
    assert "/sandbox/script.py" in engine.error_details[1]["detail"]


def test_engine_live_gate_callbacks_update_igm_tree(tmp_path: Path) -> None:
    ctx = _make_configured_ctx(tmp_path)
    engine = LiveTelemetryEngine(ctx)

    engine.push_gate(1, "POLICY", "running", "Validating UPG-SAFETY-001...")
    engine.step_tick()
    assert engine.igm.gates[0].status == "RUNNING"
    assert engine.igm.running is True

    engine.push_gate(1, "POLICY", "passed", "Static schema & AST checks passed.")
    engine.push_gate(2, "SCOPE", "failed", "Hardcoded out-of-scope URL")
    engine.step_tick()
    assert engine.igm.gates[0].status == "PASSED"
    assert engine.igm.gates[1].status == "FAILED"
    assert len(engine.error_details) == 1


# --- Textual UI + Pilot integration tests ---


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_oscilloscope_braille_threshold_and_persistence() -> None:
    empty_lines = render_latency_oscilloscope([], cols=48, rows=7, threshold_ms=3000.0)
    assert len(empty_lines) == 7
    empty_combined = "".join(ln.plain for ln in empty_lines)
    # Uses Unicode Braille cells even for baseline/threshold, fixed-width gutter, no ASCII fillers
    assert any(0x2800 <= ord(ch) <= 0x28FF for ch in empty_combined)
    assert "    0ms ┤" in empty_lines[-1].plain

    live_lines = render_latency_oscilloscope([420, 1280, 2650, 3450, 910, 1450], cols=42, rows=7, threshold_ms=3000.0)
    assert len(live_lines) == 7
    combined = "".join(ln.plain for ln in live_lines)
    assert "    0ms ┤" in live_lines[-1].plain
    # Continuous Bresenham interpolation should populate multiple Braille cells across rows
    braille_cells = [ch for ch in combined if 0x2800 <= ord(ch) <= 0x28FF]
    assert len(braille_cells) >= 30


def test_engine_missing_image_status_and_diagnostics_bundle(tmp_path: Path) -> None:
    ctx = _make_configured_ctx(tmp_path)
    engine = LiveTelemetryEngine(ctx)
    engine.push_telemetry({
        "kind": "tool_done",
        "item_id": "web-auth-surface-low-and-slow",
        "sub_item_id": "web-auth-surface-low-and-slow",
        "target": "http://10.211.55.10:8080",
        "ok": False,
        "missing_image": True,
        "fix_hint": "docker pull projectdiscovery/nuclei:latest",
        "elapsed_ms": 120,
        "findings": 0,
        "error": "nuclei MISSING_IMAGE — run: docker pull projectdiscovery/nuclei:latest",
    })
    engine.step_tick()
    st = engine.tool_states["web-auth-surface-low-and-slow"]
    assert st.status == "MISSING_IMAGE"
    assert "docker pull projectdiscovery/nuclei:latest" in st.error_summary
    diag = engine.format_diagnostics_bundle(last_n_events=25)
    assert "FRUGAL V1.4 DIAGNOSTICS" in diag
    assert "MISSING_IMAGE" in diag


def test_engine_health_decoupled_from_latency_cb_trip_and_graph_persists(tmp_path: Path) -> None:
    import time as _t
    from orchestrator import probe_loop

    ctx = _make_configured_ctx(tmp_path)
    engine = LiveTelemetryEngine(ctx)
    engine.push_sandbox_health(True, "docker 29 · python:3.12-slim")
    for lat in (420, 810, 1150, 1340, 3400):
        engine.push_telemetry({
            "kind": "health",
            "item_id": "http_endpoint_enum",
            "latency_ms": lat,
            "status_code": 200,
            "url": "http://10.211.55.10:8080/",
        })
    engine.step_tick()
    assert engine.probes_pass == 5 and engine.probes_err == 0
    assert engine.health_pct() == 100

    # Simulate a latency-triggered circuit breaker trip with 25s cooldown remaining
    st = probe_loop.default_probe_state()
    st.update({
        "pass_count": 3,
        "circuit_open": True,
        "circuit_trip_kind": "latency",
        "circuit_reason": "Sustained target latency (2 consecutive requests > 3000ms)",
        "circuit_tripped_epoch": _t.time() - 5.0,
        "circuit_cooldown_s": 30,
        "recent_latencies": [420, 810, 1150, 1340, 3400],
    })
    probe_loop.save_probe_state(st, ctx.probe_state_path)
    engine.refresh_from_disk()
    engine.step_tick()

    assert engine.circuit_state == "OPEN"
    assert engine.circuit_trip_kind == "latency"
    assert engine.circuit_cooldown_remaining_s > 0
    # Health MUST NOT slam to 0% on a latency CB trip when pass rate is 100%
    assert engine.health_pct() == 85
    # Persisted graph series stays intact after CB trip
    assert len(engine.graph_latencies()) == 5
    phase, detail, tone, _ = engine.status_widget_state()
    assert "PAUSED (LATENCY)" in phase and "retry in" in detail and tone == "igm"

    # Once cooldown expires, CB transitions automatically to HALF-OPEN
    st["circuit_opened_at"] = _t.time() - 35.0
    st["circuit_cooldown_until"] = _t.time() - 5.0
    st["circuit_tripped_epoch"] = _t.time() - 35.0
    probe_loop.save_probe_state(st, ctx.probe_state_path)
    engine.refresh_from_disk()
    engine.step_tick()
    assert engine.circuit_state == "HALF-OPEN"
    assert engine.circuit_cooldown_remaining_s == 0


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_cb_live_countdown_ticks_down_and_cb_reset_works(tmp_path: Path) -> None:
    import time as _t
    from orchestrator import probe_loop

    ctx = _make_configured_ctx(tmp_path)
    now = _t.time()
    st = probe_loop.default_probe_state()
    st.update({
        "pass_count": 4,
        "circuit_open": True,
        "circuit_trip_kind": "latency",
        "circuit_reason": "Sustained target latency",
        "circuit_opened_at": now,
        "circuit_cooldown_until": now + 2.2,
        "circuit_cooldown_s": 2,
    })
    probe_loop.save_probe_state(st, ctx.probe_state_path)

    app = FrugalTextualApp(ctx=ctx)

    async def _run() -> None:
        async with app.run_test(size=(132, 40)) as pilot:
            await pilot.pause(0.1)
            seen_rem: list[int] = [app.engine.circuit_cooldown_remaining_s]
            assert seen_rem[0] >= 2
            hdr0 = str(app.query_one("#hdr-center-left", Static).render())
            assert "OPEN (LATENCY" in hdr0

            # Let live 4Hz timer tick down visibly to 0 -> HALF-OPEN
            for _ in range(12):
                await pilot.pause(0.25)
                rem = app.engine.circuit_cooldown_remaining_s
                if rem != seen_rem[-1]:
                    seen_rem.append(rem)
                if app.engine.circuit_state == "HALF-OPEN":
                    break

            assert seen_rem[-1] == 0
            assert len(seen_rem) >= 2, f"Countdown did not visibly tick down: {seen_rem}"
            assert app.engine.circuit_state == "HALF-OPEN"

            # Manual override via `/cb reset` transitions cleanly to CLOSED
            await pilot.press("slash")
            await pilot.pause(0.05)
            for ch in "cb reset":
                await pilot.press(ch)
            await pilot.press("enter")
            await pilot.pause(0.25)
            assert app.engine.circuit_state == "CLOSED"
            await pilot.press("q")

    asyncio.run(_run())
    assert app.return_code == 0


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_autocomplete_supports_upgrade_and_errors() -> None:
    assert any(tok == "/scan" for tok, _ in match_textual_autocomplete("/sc"))
    assert any(tok == "/verify" for tok, _ in match_textual_autocomplete("/ve"))
    assert any(tok == "/igm" for tok, _ in match_textual_autocomplete("/ig"))
    assert apply_textual_tab_completion("/err") == "/errors "
    assert apply_textual_tab_completion("/igm ev") == "/igm eval "


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_app_empty_state_honest_display_and_no_igm_clutter(tmp_path: Path) -> None:
    ctx = _make_empty_ctx(tmp_path)
    # Seed a pending UPGRADE_REQUEST to prove ZERO IGM clutter appears on main view
    (ctx.candidates_dir / "UPGRADE_REQUEST-deadbeef0001.json").write_text(json.dumps({
        "request_id": "UPGRADE_REQUEST-deadbeef0001",
        "target": "http://10.211.55.10:8080",
        "arsenal_item_id": "http_endpoint_enum",
        "friction_type": "rate_limited",
        "evidence_summary": "429",
        "suggested_upgrade_kind": "tool_profile",
        "status": "open",
    }))
    app = FrugalTextualApp(ctx=ctx)

    async def _run() -> None:
        async with app.run_test(size=(132, 40)) as pilot:
            await pilot.pause(0.1)
            hdr = str(app.query_one("#hdr-left", Static).render())
            assert "UNCONFIGURED" in hdr
            checks = str(app.query_one("#checks-body", Static).render())
            assert "Idle — press 's'" in checks
            assert "UPGRADE_REQUEST" not in checks
            # Explicit `/igm` opens IGM modal on demand
            await pilot.press("slash")
            await pilot.pause(0.05)
            for ch in "igm":
                await pilot.press(ch)
            await pilot.press("enter")
            await pilot.pause(0.1)
            assert isinstance(app.screen, DetailModal)
            await pilot.press("escape")
            await pilot.pause(0.05)
            # Press `e` opens empty errors modal
            await pilot.press("e")
            await pilot.pause(0.05)
            assert isinstance(app.screen, DetailModal)
            await pilot.press("escape")
            await pilot.pause(0.05)
            await pilot.press("q")

    asyncio.run(_run())
    assert app.return_code == 0


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_app_findings_first_scan_false_pos_toggle_and_verify(tmp_path: Path) -> None:
    from prober.verifier import HttpResponse

    spa_html = "<!doctype html><html><body><div id='root'></div><script src='/app.js'></script></body></html>"
    patched = {"hsts": False}

    def fake_fetch(url: str, method: str = "GET", headers=None, timeout_s: float = 10.0) -> HttpResponse:
        if "frugal-check" in url:
            return HttpResponse(url, 200, {"content-type": "text/html"}, "text/html", spa_html, 18)
        hdrs = {
            "content-type": "text/html",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
        }
        if patched["hsts"]:
            hdrs["strict-transport-security"] = "max-age=31536000; includeSubDomains"
        return HttpResponse(url, 200, hdrs, "text/html", spa_html, 22)

    ctx = _make_configured_ctx(tmp_path, target_url="https://app.example.test")
    app = FrugalTextualApp(ctx=ctx, url_fetcher=fake_fetch)

    async def _run() -> None:
        async with app.run_test(size=(132, 40)) as pilot:
            await pilot.pause(0.1)
            # Press 's' -> runs verified scan with soft-404 baseline
            await pilot.press("s")
            for _ in range(20):
                if len(app.engine.incidents) == 2 and len(app.engine.false_positives) == 4:
                    break
                await pilot.pause(0.1)

            assert len(app.engine.incidents) == 2
            assert {i["vuln_class"] for i in app.engine.incidents} == {"missing_csp", "missing_hsts"}
            assert len(app.engine.false_positives) == 4
            footer = str(app.query_one("#incident-footer", Static).render())
            assert "4 soft-404 false positive(s) suppressed" in footer

            # Default list shows ONLY the 2 CONFIRMED incidents
            lv = app.query_one("#incident-list", ListView)
            assert len(lv.children) == 2

            # Press 'f' -> toggles suppressed false positives visible (2 + 4 = 6 rows)
            await pilot.press("f")
            await pilot.pause(0.1)
            assert len(lv.children) == 6
            await pilot.press("f")
            await pilot.pause(0.1)
            assert len(lv.children) == 2

            # Select missing_hsts and press 'v' after patching -> transitions OPEN -> MITIGATED
            hsts_idx = next(idx for idx, inc in enumerate(app.engine.incidents) if inc["vuln_class"] == "missing_hsts")
            lv.index = hsts_idx
            app._selected_incident = app.engine.incidents[hsts_idx]
            patched["hsts"] = True
            await pilot.press("v")
            for _ in range(20):
                refreshed = incident_ledger.query_incidents(ledger_path=ctx.ledger_path)
                by_rule = {i["vuln_class"]: i["status"] for i in refreshed}
                if by_rule.get("missing_hsts") == "mitigated":
                    break
                await pilot.pause(0.1)

            refreshed = incident_ledger.query_incidents(ledger_path=ctx.ledger_path)
            by_rule = {i["vuln_class"]: i["status"] for i in refreshed}
            assert by_rule["missing_hsts"] == "mitigated"
            assert by_rule["missing_csp"] == "open"

            # Press 'r' -> opens security_report.md preview modal
            await pilot.press("r")
            await pilot.pause(0.15)
            assert isinstance(app.screen, DetailModal)
            await pilot.press("escape")
            await pilot.pause(0.05)

            await pilot.press("q")

    asyncio.run(_run())
    assert app.return_code == 0


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_textual_app_live_probe_updates_all_panes_and_surfaces_sandbox_errors(tmp_path: Path) -> None:
    ctx = _make_configured_ctx(tmp_path)
    app = FrugalTextualApp(ctx=ctx)

    def live_sim_probe_executor(item_id, target, **kwargs):
        # Record a real finding into incident_ledger and emit real telemetry + sandbox error
        app.engine.push_telemetry({
            "kind": "tool_start",
            "item_id": item_id,
            "sub_item_id": item_id,
            "target": target,
            "step": "probe",
            "angle": "baseline-fast",
        })
        app.engine.push_telemetry({
            "kind": "health",
            "item_id": item_id,
            "latency_ms": 184,
            "status_code": 200,
            "url": target,
        })
        inc_summary = incident_ledger.record_incidents(
            target,
            [
                {
                    "tool_id": item_id,
                    "vuln_class": "missing_hsts",
                    "title": "Missing HSTS header on target",
                    "severity": "high",
                    "location": target,
                    "evidence": "Strict-Transport-Security absent in HTTP 200 response",
                }
            ],
            ledger_path=ctx.ledger_path,
        )
        app.engine.push_telemetry({
            "kind": "tool_done",
            "item_id": item_id,
            "sub_item_id": item_id,
            "target": target,
            "ok": True,
            "elapsed_ms": 184,
            "findings": 1,
            "error": None,
        })
        return {
            "ok": True,
            "blocked": False,
            "item_id": item_id,
            "target": target,
            "incidents": inc_summary,
            "mitigated": [],
            "upgrade_requests": [],
            "health_events": [{"status_code": 200, "latency_ms": 184}],
        }

    ctx.probe_executor = live_sim_probe_executor

    async def _run() -> None:
        async with app.run_test(size=(132, 40)) as pilot:
            await pilot.pause(0.1)
            assert len(app.engine.incidents) == 0

            # Press `o` -> triggers real probe pass via probe_loop.py
            await pilot.press("o")
            await pilot.pause(0.45)

            assert app.engine.sweeps == 1
            assert app.engine.avg_latency_ms() == 184
            assert len(app.engine.incidents) == 1
            badges = str(app.query_one("#incident-badges", Static).render())
            assert "[HIGH: 1]" in badges
            assert "[OPEN: 1]" in badges

            # Enter on incident opens DetailModal; pressing `c` inside copies full details
            copied_payloads: list[str] = []
            orig_copy = app.copy_to_clipboard

            def _capture_copy(text: str) -> None:
                copied_payloads.append(text)
                orig_copy(text)

            app.copy_to_clipboard = _capture_copy  # type: ignore[method-assign]

            lv = app.query_one("#incident-list", ListView)
            lv.focus()
            await pilot.press("c")
            await pilot.pause(0.05)
            assert any("Missing HSTS header" in p for p in copied_payloads)

            await pilot.press("y")
            await pilot.pause(0.05)
            assert any("FRUGAL V1.4 DIAGNOSTICS" in p for p in copied_payloads)

            await pilot.press("enter")
            await pilot.pause(0.05)
            assert isinstance(app.screen, DetailModal)
            await pilot.press("c")
            await pilot.pause(0.05)
            assert any("=== Incident" in p for p in copied_payloads)
            await pilot.press("escape")
            await pilot.pause(0.05)

            # Slash command + Tab autocomplete -> `/status`
            await pilot.press("slash")
            await pilot.pause(0.05)
            cmd_input = app.query_one("#cmd-input", Input)
            assert app.focused is cmd_input
            await pilot.press("s", "t", "tab")
            await pilot.pause(0.05)
            assert cmd_input.value == "/status "
            await pilot.press("enter")
            await pilot.pause(0.25)

            # Verify sandbox exception surfaces cleanly in event stream without crashing
            app.engine.push_telemetry({
                "kind": "tool_done",
                "item_id": "http_endpoint_enum",
                "sub_item_id": "http_endpoint_enum",
                "target": "http://10.211.55.10:8080",
                "ok": False,
                "elapsed_ms": 42,
                "findings": 0,
                "error": "File '/sandbox/script.py', line 96: URLError timed out",
            })
            await pilot.pause(0.35)
            assert len(app.engine.error_details) >= 1
            await pilot.press("e")
            await pilot.pause(0.05)
            assert isinstance(app.screen, DetailModal)
            await pilot.press("escape")
            await pilot.pause(0.05)

            # Verify structured TIMEOUT state renders separately from ERROR
            app.engine.push_telemetry({
                "kind": "tool_done",
                "item_id": "web-auth-surface-low-and-slow",
                "sub_item_id": "web-auth-surface-low-and-slow",
                "target": "http://10.211.55.10:8080",
                "ok": False,
                "timed_out": True,
                "elapsed_ms": 25000,
                "findings": 0,
                "error": "nuclei TIMEOUT after 25s (0 partial finding(s))",
            })
            await pilot.pause(0.3)
            assert app.engine.tool_states["web-auth-surface-low-and-slow"].status == "TIMEOUT"

            # Verify `/report` slash command generates security_report.md and opens preview modal
            await pilot.press("slash")
            await pilot.pause(0.05)
            await pilot.press("r", "e", "p", "tab", "enter")
            await pilot.pause(0.25)
            assert isinstance(app.screen, DetailModal)
            await pilot.press("escape")
            await pilot.pause(0.05)

            await pilot.press("q")

    asyncio.run(_run())
    assert app.return_code == 0
