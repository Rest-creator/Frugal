"""Unit & CLI tests for Phase 2: Continuous Probe Loop, Circuit Breaker & CLI."""
from __future__ import annotations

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

import scope  # noqa: E402
from orchestrator import probe_loop  # noqa: E402


class TestProbeLoopAndCLI(unittest.TestCase):
    def _lab_policy(self) -> dict:
        return {
            "allowlisted_hosts": ["victim"],
            "allowlisted_cidrs": ["10.211.55.0/24"],
            "allowlisted_urls": ["http://10.211.55.10:8080"],
            "blocked_cidrs": list(scope.DEFAULT_BLOCKED_CIDRS),
            "max_rps": 5.0,
            "max_concurrency": 2,
            "max_duration_s": 60,
        }

    def test_angle_and_item_rotation_across_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            state_file = t / "probe_state.json"
            seen: list[tuple[str, str]] = []

            def fake_exec(item_id, target, angle_overrides=None, **_kw):
                seen.append((item_id, (angle_overrides or {}).get("angle_name", "")))
                return {
                    "ok": True,
                    "blocked": False,
                    "item_id": item_id,
                    "target": target,
                    "incidents": {"created": [], "updated": [], "reopened": []},
                    "mitigated": [],
                    "upgrade_requests": [],
                    "health_events": [{"status_code": 200, "latency_ms": 45}],
                }

            outcomes = probe_loop.run_continuous_loop(
                target="http://10.211.55.10:8080",
                interval_s=0,
                max_passes=3,
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=fake_exec,
            )
            self.assertEqual(len(outcomes), 3)
            angles = [a for _i, a in seen]
            self.assertEqual(angles, ["baseline-fast", "low-and-slow-browser", "api-client-deep"])
            self.assertGreaterEqual(len({i for i, _a in seen}), 2)

    def test_circuit_breaker_trips_and_resets_via_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            state_file = t / "probe_state.json"

            def unhealthy_exec(item_id, target, **_kw):
                return {
                    "ok": True,
                    "blocked": False,
                    "item_id": item_id,
                    "target": target,
                    "incidents": {"created": [], "updated": [], "reopened": []},
                    "mitigated": [],
                    "upgrade_requests": [],
                    "health_events": [
                        {"status_code": 503, "latency_ms": 120},
                        {"status_code": 502, "latency_ms": 130},
                        {"status_code": 500, "latency_ms": 140},
                    ],
                }

            out1 = probe_loop.run_probe_pass(
                target="http://10.211.55.10:8080",
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=unhealthy_exec,
            )
            self.assertTrue(out1["circuit_open"])

            # Subsequent pass must refuse while breaker is open
            out2 = probe_loop.run_probe_pass(
                target="http://10.211.55.10:8080",
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=unhealthy_exec,
            )
            self.assertFalse(out2["ok"])
            self.assertTrue(out2["circuit_open"])

            # Reset via CLI `frugal probe status --reset-breaker`
            proc = subprocess.run(
                [sys.executable, str(CLI), "probe", "status", "--reset-breaker", "--json", "--state-file", str(state_file)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["state"]["circuit_open"])

    def test_cli_arsenal_list_and_show(self):
        lst = subprocess.run([sys.executable, str(CLI), "arsenal", "list", "--json"], capture_output=True, text=True)
        self.assertEqual(lst.returncode, 0, lst.stderr)
        items = json.loads(lst.stdout)
        self.assertGreaterEqual(len(items), 5)

        show = subprocess.run(
            [sys.executable, str(CLI), "arsenal", "show", "web-recon-to-header-audit", "--json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(show.returncode, 0, show.stderr)
        chain = json.loads(show.stdout)
        self.assertEqual(chain["kind"], "chain")
        self.assertEqual(len(chain["data"]["steps"]), 2)

    def test_single_isolated_latency_jitter_does_not_trip_cb_and_cooldown_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            state_file = t / "probe_state.json"

            # One isolated request at 3400ms inside an 8-request sweep should NOT trip CB
            ok, reason = probe_loop.evaluate_target_health([
                {"status_code": 200, "latency_ms": 900},
                {"status_code": 200, "latency_ms": 3400},
                {"status_code": 200, "latency_ms": 850},
            ])
            self.assertTrue(ok, f"Isolated jitter should not trip CB: {reason}")

            # Two consecutive slow requests (>3000ms) DO trip CB with trip_kind='latency'
            ok2, reason2 = probe_loop.evaluate_target_health([
                {"status_code": 200, "latency_ms": 3300},
                {"status_code": 200, "latency_ms": 3500},
            ])
            self.assertFalse(ok2)
            self.assertEqual(probe_loop.classify_trip_kind(reason2), "latency")

            # After cooldown expires, run_probe_pass executes a HALF-OPEN recovery pass and closes CB
            st = probe_loop.default_probe_state()
            st.update({
                "circuit_open": True,
                "circuit_reason": reason2,
                "circuit_trip_kind": "latency",
                "circuit_tripped_epoch": 1.0,  # long ago -> cooldown expired
                "circuit_cooldown_s": 30,
            })
            probe_loop.save_probe_state(st, state_file)

            def healthy_exec(item_id, target, **_kw):
                return {
                    "ok": True,
                    "blocked": False,
                    "item_id": item_id,
                    "target": target,
                    "incidents": {"created": [], "updated": [], "reopened": []},
                    "mitigated": [],
                    "upgrade_requests": [],
                    "health_events": [{"status_code": 200, "latency_ms": 180}],
                }

            out = probe_loop.run_probe_pass(
                target="http://10.211.55.10:8080",
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=healthy_exec,
            )
            self.assertTrue(out["ok"])
            self.assertFalse(out["circuit_open"])
            self.assertFalse(out["state"]["circuit_open"])
            self.assertEqual(out["state"]["recent_latencies"], [180])


if __name__ == "__main__":
    unittest.main()
