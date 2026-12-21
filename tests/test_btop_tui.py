"""Unit & integration tests for Frugal's btop-inspired TUI (`cli/tui/`)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cli.tui.braille import (  # noqa: E402
    BRAILLE_BASE,
    BrailleCanvas,
    plot_latency_series,
    render_block_meter,
)
from cli.tui.commands import TuiContext, execute_slash_command  # noqa: E402
from cli.tui.mascot import (  # noqa: E402
    format_active_arsenal_row,
    get_avatar_frames,
    get_status_phrase,
    render_mascot_block,
)
from cli.tui.widgets import (  # noqa: E402
    build_rounded_box,
    fit_text,
    format_gate_bar,
    match_slash_autocomplete,
)


class TestBrailleGraphing(unittest.TestCase):
    def test_braille_bitmask_encoding_corners(self):
        c = BrailleCanvas(1, 1)
        c.set_pixel(0, 0)  # top-left = 0x01
        c.set_pixel(1, 3)  # bottom-right = 0x80
        lines = c.render_lines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(ord(lines[0][0]), BRAILLE_BASE | 0x01 | 0x80)

    def test_plot_latency_series_with_threshold_and_gradient(self):
        out = plot_latency_series([40, 180, 420, 1200, 2600, 3100], cols=16, rows=4, threshold=3000)
        self.assertEqual(len(out["lines"]), 4)
        self.assertEqual(len(out["y_labels"]), 4)
        self.assertEqual(out["row_severities"][0], "high")
        self.assertEqual(out["row_severities"][-1], "low")
        # Every character must be in U+2800..U+28FF
        for row in out["lines"]:
            self.assertEqual(len(row), 16)
            for ch in row:
                self.assertTrue(0x2800 <= ord(ch) <= 0x28FF)

    def test_segmented_block_meter(self):
        self.assertEqual(render_block_meter(10, 10, width=8), "████████")
        self.assertEqual(render_block_meter(0, 10, width=8), "░░░░░░░░")
        mid = render_block_meter(5, 10, width=8)
        self.assertEqual(len(mid), 8)
        self.assertTrue(mid.startswith("████"))


class TestWidgets(unittest.TestCase):
    def test_rounded_box_and_fit_text(self):
        box = build_rounded_box("¹ TELEMETRY", ["line one", "a" * 80], width=30, height=5, right_hint="q:quit")
        self.assertEqual(len(box), 5)
        self.assertTrue(box[0].startswith("╭─[ ¹ TELEMETRY ]"))
        self.assertTrue(box[0].endswith("╮"))
        self.assertTrue(box[-1].startswith("╰") and box[-1].endswith("╯"))
        for row in box:
            self.assertEqual(len(row), 30)
        self.assertEqual(fit_text("abcdef", 4), "abc…")

    def test_slash_autocomplete_and_gate_bar(self):
        m1 = match_slash_autocomplete("/pr")
        self.assertEqual([t for t, _ in m1], ["/probe"])
        m2 = match_slash_autocomplete("/upgrades eval UPGR", extra_ids=["UPGRADE_REQUEST-abc"])
        self.assertEqual([t for t, _ in m2], ["UPGRADE_REQUEST-abc"])

        bar = format_gate_bar(
            {
                "verdict": "approved_for_human_review",
                "benchmark_results": [
                    {"test_id": "GATE-1-STATIC-SAFETY", "pass": True},
                    {"test_id": "GATE-2-SCOPE-ALLOWLIST", "pass": True},
                    {"test_id": "GATE-3-BLAST-RADIUS-LIVENESS", "pass": True},
                    {"test_id": "GATE-4-SIGNAL-QUALITY", "pass": True},
                ],
            },
            width=80,
        )
        self.assertEqual(bar.count("✓"), 4)
        self.assertIn("Human", bar)


class TestTuiSlashCommands(unittest.TestCase):
    def test_end_to_end_slash_commands_in_isolated_temp_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cands = t / "candidates"
            cands.mkdir()

            def fake_exec(item_id, target, **_kw):
                return {
                    "ok": True,
                    "blocked": False,
                    "item_id": item_id,
                    "target": target,
                    "incidents": {"created": [], "updated": [], "reopened": []},
                    "mitigated": [],
                    "upgrade_requests": [],
                    "health_events": [{"status_code": 200, "latency_ms": 95}],
                }

            ctx = TuiContext(
                scope_path=t / "scope.json",
                ledger_path=t / "incidents.jsonl",
                probe_state_path=t / "probe_state.json",
                candidates_dir=cands,
                verdicts_dir=t / "verdicts",
                approvals_dir=t / "approvals",
                backups_dir=t / "backups",
                deploy_ledger_path=t / "version_ledger.jsonl",
                arsenal_live_dir=t / "arsenal_live",
                probe_executor=fake_exec,
            )

            req = {
                "request_id": "UPGRADE_REQUEST-tui01",
                "target": "http://10.211.55.10:8080",
                "arsenal_item_id": "web-baseline-headers",
                "friction_type": "rate_limited",
                "evidence_summary": "429 on /api",
                "suggested_upgrade_kind": "tool_profile",
                "observed_at": "2026-12-10T00:00:00Z",
                "status": "open",
            }
            (cands / "UPGRADE_REQUEST-tui01.json").write_text(json.dumps(req))

            self.assertTrue(execute_slash_command("/target set http://10.211.55.10:8080", ctx).ok)
            self.assertTrue(execute_slash_command("/target verify http://10.211.55.10:8080", ctx).ok)
            self.assertFalse(execute_slash_command("/target verify 169.254.169.254", ctx).ok)

            r_probe = execute_slash_command("/probe once http://10.211.55.10:8080", ctx)
            self.assertTrue(r_probe.ok, r_probe.summary)
            self.assertEqual(ctx.latencies, [95])

            self.assertTrue(execute_slash_command("/incidents all", ctx).ok)
            self.assertTrue(execute_slash_command("/arsenal list", ctx).ok)

            r_eval = execute_slash_command("/upgrades eval UPGRADE_REQUEST-tui01 --deterministic", ctx)
            self.assertTrue(r_eval.ok, r_eval.summary)
            self.assertIsNotNone(r_eval.verdict)
            vid = r_eval.verdict["verdict_id"]

            self.assertTrue(execute_slash_command(f'/approve {vid} "LGTM"', ctx).ok)
            self.assertTrue(execute_slash_command(f"/deploy {vid}", ctx).ok)

            deploy_entry = json.loads((t / "version_ledger.jsonl").read_text().splitlines()[-1])
            self.assertTrue(execute_slash_command(f"/rollback {deploy_entry['deploy_id']}", ctx).ok)
            self.assertTrue(execute_slash_command("/quit", ctx).should_quit)

    def test_mascot_animation_phrases_and_live_step_streaming(self):
        from orchestrator import probe_loop

        # Idle vs active avatar frames & phase phrases
        idle_f = get_avatar_frames("idle", 0)
        act_f0 = get_avatar_frames("probing", 0)
        act_f2 = get_avatar_frames("probing", 2)
        self.assertEqual(len(idle_f), 3)
        self.assertNotEqual(idle_f, act_f0)
        self.assertNotEqual(act_f0, act_f2)

        self.assertIn("perimeter", get_status_phrase("idle", 0))
        self.assertNotEqual(get_status_phrase("probing", 0), get_status_phrase("probing", 25))
        self.assertIn("quarantine", get_status_phrase("iem", 0).lower())

        block = render_mascot_block("probing", 0, started_at=10.0, subtitle="hbca.tech", now=14.2)
        self.assertEqual(len(block), 3)
        self.assertIn("[4.2s]", block[0])
        self.assertIn("hbca.tech", block[1])

        active_row = format_active_arsenal_row("web-recon-to-header-audit", "default", is_active=True, step_label="step 1/2", tick=1)
        idle_row = format_active_arsenal_row("web-baseline-headers", "default", is_active=False)
        self.assertIn("[FIRING]", active_row)
        self.assertIn("step 1/2", active_row)
        self.assertIn("[ARS]", idle_row)

        # on_event and on_step fire during run_probe_pass on bare domain hbca.tech
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            scope_path = t / "scope.json"
            pol = {"allowlisted_hosts": ["hbca.tech"], "allowlisted_cidrs": [], "allowlisted_urls": [], "max_rps": 5.0, "max_concurrency": 2, "max_duration_s": 60}
            import scope as scope_mod
            scope_mod.save_scope(pol, scope_path=scope_path)

            seen_events: list[str] = []
            seen_steps: list[tuple[str, str]] = []

            def fake_exec(item_id, target, **_kw):
                self.assertEqual(target, "https://hbca.tech")
                return {
                    "ok": True, "blocked": False, "item_id": item_id, "target": target,
                    "incidents": {"created": [], "updated": [], "reopened": []},
                    "mitigated": [], "upgrade_requests": [], "health_events": [{"status_code": 200, "latency_ms": 88}],
                }

            out = probe_loop.run_probe_pass(
                target="hbca.tech",
                state_path=t / "probe_state.json",
                scope_path=scope_path,
                executor=fake_exec,
                on_event=seen_events.append,
                on_step=lambda i, s: seen_steps.append((i, s)),
            )
            self.assertTrue(out["ok"])
            self.assertTrue(any("▶ Firing" in e and "https://hbca.tech" in e for e in seen_events))
            self.assertEqual(len(seen_steps), 1)


if __name__ == "__main__":
    unittest.main()
