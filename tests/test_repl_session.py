"""Unit & integration tests for Frugal's interactive REPL, visuals, and slash commands."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "frugal_cli.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cli.repl.commands import ReplContext, build_completer, dispatch_line  # noqa: E402
from cli.repl.visuals import (  # noqa: E402
    render_gate_pipeline,
    render_latency_sparkline,
    render_severity_bars,
)


class TestReplVisuals(unittest.TestCase):
    def test_severity_bars_empty_and_populated(self):
        empty = render_severity_bars([], color=False)
        self.assertIn("no incidents recorded yet", empty)

        data = [
            {"severity": "critical", "status": "open"},
            {"severity": "high", "status": "open"},
            {"severity": "high", "status": "mitigated"},
            {"severity": "low", "status": "open"},
        ]
        rendered = render_severity_bars(data, width=100, color=False)
        self.assertIn("CRITICAL", rendered)
        self.assertIn("HIGH", rendered)
        self.assertIn("█", rendered)
        self.assertIn("open:1 mit:1", rendered)

    def test_latency_sparkline_empty_and_populated(self):
        self.assertIn("no probe passes", render_latency_sparkline([], color=False))
        history = [
            {"latency_ms": 50, "outcome": "clean"},
            {"latency_ms": 220, "outcome": "incident"},
            {"latency_ms": 800, "outcome": "friction"},
            {"latency_ms": 3500, "outcome": "error"},
        ]
        out = render_latency_sparkline(history, breaker_threshold_ms=3000, color=False)
        self.assertIn("min=50ms", out)
        self.assertIn("max=3500ms", out)
        for ch in ("●", "▲", "⚡", "✖"):
            self.assertIn(ch, out)

    def test_gate_pipeline_approved_and_rejected(self):
        self.assertIn("Human Gate", render_gate_pipeline(None, color=False))
        verdict = {
            "verdict": "approved_for_human_review",
            "benchmark_results": [
                {"test_id": "GATE-1-STATIC-SAFETY", "pass": True},
                {"test_id": "GATE-2-SCOPE-ALLOWLIST", "pass": True},
                {"test_id": "GATE-3-BLAST-RADIUS-LIVENESS", "pass": True},
                {"test_id": "GATE-4-SIGNAL-QUALITY", "pass": True},
            ],
        }
        ok_pipe = render_gate_pipeline(verdict, color=False)
        self.assertEqual(ok_pipe.count("✓"), 4)
        self.assertIn("Human Gate", ok_pipe)

        verdict["verdict"] = "rejected"
        verdict["benchmark_results"][0]["pass"] = False
        bad_pipe = render_gate_pipeline(verdict, color=False)
        self.assertIn("✖ Gate 1", bad_pipe)
        self.assertIn("Rejected", bad_pipe)


class TestReplCommandsAndSession(unittest.TestCase):
    def _run_cmd(self, line: str, ctx: ReplContext) -> tuple[bool, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            keep_going = dispatch_line(line, ctx)
        return keep_going, buf.getvalue()

    def test_full_slash_command_workflow_in_isolated_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cands = t / "candidates"
            cands.mkdir()

            def fake_probe_exec(item_id, target, **_kw):
                return {
                    "ok": True,
                    "blocked": False,
                    "item_id": item_id,
                    "target": target,
                    "incidents": {"created": ["INC-abc123456789"], "updated": [], "reopened": []},
                    "mitigated": [],
                    "upgrade_requests": [],
                    "health_events": [{"status_code": 200, "latency_ms": 115}],
                }

            ctx = ReplContext(
                scope_path=t / "scope.json",
                ledger_path=t / "incidents.jsonl",
                md_out_path=t / "incidents.md",
                probe_state_path=t / "probe_state.json",
                candidates_dir=cands,
                verdicts_dir=t / "verdicts",
                approvals_dir=t / "approvals",
                backups_dir=t / "backups",
                deploy_ledger_path=t / "version_ledger.jsonl",
                arsenal_live_dir=t / "arsenal_live",
                probe_executor=fake_probe_exec,
            )

            # Seed an upgrade request to test /upgrades eval -> /approve -> /deploy
            req = {
                "request_id": "UPGRADE_REQUEST-repl01",
                "target": "http://10.211.55.10:8080",
                "arsenal_item_id": "web-baseline-headers",
                "friction_type": "rate_limited",
                "evidence_summary": "429 on /api",
                "suggested_upgrade_kind": "tool_profile",
                "observed_at": "2026-12-10T00:00:00Z",
                "status": "open",
            }
            (cands / "UPGRADE_REQUEST-repl01.json").write_text(json.dumps(req))

            keep, out = self._run_cmd("/status", ctx)
            self.assertTrue(keep)
            self.assertIn("SEALED", out)

            _, out = self._run_cmd("/target set http://10.211.55.10:8080", ctx)
            self.assertIn("Scope updated", out)

            _, out = self._run_cmd("/probe once http://10.211.55.10:8080", ctx)
            self.assertIn("Pass #1", out)
            self.assertEqual(len(ctx.pass_history), 1)

            _, out = self._run_cmd("/graph", ctx)
            self.assertIn("Probe Latency", out)
            self.assertIn("Arsenal Coverage", out)

            _, out = self._run_cmd("/arsenal list", ctx)
            self.assertIn("web-baseline-headers", out)

            _, out = self._run_cmd("/incidents all", ctx)
            self.assertIn("Incident Severity Distribution", out)

            _, out = self._run_cmd("/upgrades eval UPGRADE_REQUEST-repl01 --deterministic", ctx)
            self.assertIn("approved_for_human_review", out)
            verdict_files = list(ctx.verdicts_dir.glob("VERDICT-*.json"))
            self.assertEqual(len(verdict_files), 1)
            vid = verdict_files[0].stem

            _, out = self._run_cmd(f'/approve {vid} "LGTM in REPL"', ctx)
            self.assertIn("Approval recorded", out)

            _, out = self._run_cmd(f"/deploy {vid}", ctx)
            self.assertIn("DEPLOYED", out)

            # Readline completer discovers slash commands & dynamic IDs
            completer = build_completer(ctx)
            self.assertEqual(completer("/up", 0), "/upgrades")
            self.assertEqual(completer("UPGRADE_REQUEST-repl", 0), "UPGRADE_REQUEST-repl01")

            keep, _ = self._run_cmd("/exit", ctx)
            self.assertFalse(keep)

    def test_zero_arg_cli_enters_repl_and_handles_piped_slash_commands(self):
        proc = subprocess.run(
            [sys.executable, str(CLI)],
            input="/help\n/exit\n",
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Frugal V1", proc.stdout)
        self.assertIn("Frugal Slash Commands", proc.stdout)


if __name__ == "__main__":
    unittest.main()
