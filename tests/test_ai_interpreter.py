"""Unit and Textual Pilot tests for Frugal's opt-in Local CLI AI Interpreter."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

import scope
from ai import (
    SUPPORTED_AGENTS,
    AgentResult,
    build_live_snapshot,
    detect_installed_agents,
    resolve_agent,
)
from ai.agent_bridge import build_agent_command
from cli.tui.commands import TuiContext
from cli.tui.textual_state import LiveTelemetryEngine
from reporter import incident_ledger

try:
    import textual  # noqa: F401
    from textual.containers import Vertical
    from textual.widgets import Static

    from cli.tui.textual_app import FrugalTextualApp

    HAS_TEXTUAL = True
except ImportError:
    HAS_TEXTUAL = False


def _make_ctx(tmp_path: Path) -> TuiContext:
    scope_path = tmp_path / "scope.json"
    pol = scope.default_policy()
    pol["allowlisted_urls"] = ["https://app.example.test"]
    scope.save_scope(pol, scope_path=scope_path)
    ledger_path = tmp_path / "incidents.jsonl"
    incident_ledger.record_incidents(
        "https://app.example.test",
        [
            {
                "tool_id": "http_endpoint_enum",
                "vuln_class": "sensitive_endpoint_exposure",
                "title": "Sensitive endpoint accessible (/.env)",
                "severity": "critical",
                "location": "https://app.example.test/.env",
                "evidence": "HTTP 200 on /.env",
            },
            {
                "tool_id": "web-headers-tls",
                "vuln_class": "missing_hsts",
                "title": "Missing HSTS on /",
                "severity": "medium",
                "location": "https://app.example.test/",
                "evidence": "HSTS absent",
            },
            {
                "tool_id": "web-headers-tls",
                "vuln_class": "missing_hsts",
                "title": "Missing HSTS on /api",
                "severity": "medium",
                "location": "https://app.example.test/api",
                "evidence": "HSTS absent",
            },
        ],
        ledger_path=ledger_path,
    )
    for d in ("candidates", "verdicts", "approvals", "backups"):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
    return TuiContext(
        scope_path=scope_path,
        ledger_path=ledger_path,
        probe_state_path=tmp_path / "probe_state.json",
        orchestrator_state_path=tmp_path / "orch_state.json",
        candidates_dir=tmp_path / "candidates",
        verdicts_dir=tmp_path / "verdicts",
        approvals_dir=tmp_path / "approvals",
        backups_dir=tmp_path / "backups",
        deploy_ledger_path=tmp_path / "version_ledger.jsonl",
        arsenal_live_dir=tmp_path / "arsenal_live",
    )


def test_agent_detection_and_missing_cli_message() -> None:
    with patch("ai.agent_bridge.shutil.which", return_value=None):
        assert detect_installed_agents() == []
        agent, msg = resolve_agent("auto")
        assert agent is None
        for cli_name in SUPPORTED_AGENTS:
            assert cli_name in msg
        assert "config.toml" in msg

    with patch("ai.agent_bridge.shutil.which", side_effect=lambda n: f"/usr/bin/{n}" if n == "agy" else None):
        found = detect_installed_agents()
        assert [f["name"] for f in found] == ["agy"]
        agent, path = resolve_agent("auto")
        assert agent == "agy"
        assert path == "/usr/bin/agy"


def test_build_agent_commands_enforce_read_only_print_mode(tmp_path: Path) -> None:
    c_cmd, c_pre = build_agent_command("claude", "/bin/claude", system_prompt="sys")
    assert "-p" in c_cmd and "--safe-mode" in c_cmd and "--tools" in c_cmd and not c_pre

    a_cmd, a_pre = build_agent_command("agy", "/bin/agy", system_prompt="sys")
    assert "--print" in a_cmd and "--sandbox" in a_cmd and a_pre

    x_cmd, x_pre = build_agent_command("codex", "/bin/codex", system_prompt="sys", out_file=tmp_path / "out.txt")
    assert "exec" in x_cmd and "read-only" in x_cmd and "--ephemeral" in x_cmd and x_pre

    g_cmd, g_pre = build_agent_command("gemini", "/bin/gemini", system_prompt="sys")
    assert "-p" in g_cmd and "plan" in g_cmd and g_pre


def test_build_live_snapshot_contains_real_sections_and_groups_duplicates(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    engine = LiveTelemetryEngine(ctx)
    snap = build_live_snapshot(engine, max_events=20)
    assert "https://app.example.test" in snap
    assert "Swarm Tools (arsenal/registry.py)" in snap
    assert "Deduplicated Incidents" in snap
    assert "sensitive_endpoint_exposure" in snap
    assert "missing_hsts x2" in snap
    assert "IGM Self-Improvement Pipeline" in snap
    assert "Last 20 Live Event Stream Lines" in snap


@pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not installed in this interpreter")
def test_ai_panel_opt_in_zero_idle_calls_toggle_refresh_copy_and_error(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    calls: list[dict] = []

    def fake_probe_exec(item_id, target, **kwargs):
        return {
            "ok": True,
            "blocked": False,
            "item_id": item_id,
            "target": target,
            "incidents": {"created": [], "updated": [], "reopened": []},
            "mitigated": [],
            "upgrade_requests": [],
            "health_events": [{"status_code": 200, "latency_ms": 110}],
        }

    ctx.probe_executor = fake_probe_exec

    def spy_invoker(system_prompt, user_prompt, *, agent=None, cancel_event=None, **_kw):
        calls.append({"agent": agent, "prompt_len": len(user_prompt)})
        if len(calls) == 2:
            return AgentResult(ok=False, agent="claude", text="", error="`claude` hit a rate/quota limit", elapsed_s=0.1)
        return AgentResult(
            ok=True,
            agent=agent or "claude",
            text=(
                "1. What's Happening:\n"
                "- Target https://app.example.test probed cleanly (CB CLOSED).\n"
                "2. Key Risks / Findings:\n"
                "- [CRITICAL] /.env exposure needs immediate check.\n"
                "- [MEDIUM] missing_hsts across 2 routes.\n"
                "3. Recommended Next Action:\n"
                "- Verify /.env returns 404 and enable HSTS at the edge proxy."
            ),
            elapsed_s=0.4,
        )

    app = FrugalTextualApp(ctx=ctx, ai_invoker=spy_invoker)
    copied: list[str] = []
    orig_copy = app.copy_to_clipboard
    app.copy_to_clipboard = lambda txt: (copied.append(txt), orig_copy(txt))  # type: ignore[method-assign]

    async def _run() -> None:
        async with app.run_test(size=(132, 42)) as pilot:
            await pilot.pause(0.15)
            # Startup MUST NOT open AI panel or invoke any AI CLI
            ai_pane = app.query_one("#pane-ai", Vertical)
            assert not ai_pane.has_class("visible")
            assert len(calls) == 0

            # Running a probe (`o`) MUST NOT invoke any AI CLI either
            await pilot.press("o")
            await pilot.pause(0.35)
            assert len(calls) == 0
            assert not ai_pane.has_class("visible")

            # Press `a` -> opens AI INTERPRETER panel and invokes local agent once
            await pilot.press("a")
            await pilot.pause(0.3)
            assert ai_pane.has_class("visible")
            assert len(calls) == 1
            body = str(app.query_one("#ai-body", Static).render())
            assert "What's Happening" in body
            assert "Recommended Next Action" in body

            # Press `c` while AI panel is focused -> copies AI interpretation
            await pilot.press("c")
            await pilot.pause(0.05)
            assert any("What's Happening" in c for c in copied)

            # Press `r` -> refreshes; simulates quota error cleanly without crashing TUI
            await pilot.press("r")
            await pilot.pause(0.3)
            assert len(calls) == 2
            err_body = str(app.query_one("#ai-body", Static).render())
            assert "quota" in err_body.lower()

            # Press `a` again -> closes AI panel cleanly
            await pilot.press("a")
            await pilot.pause(0.05)
            assert not ai_pane.has_class("visible")

            await pilot.press("q")

    asyncio.run(_run())
    assert app.return_code == 0
