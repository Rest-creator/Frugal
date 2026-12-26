"""Unit & CLI tests for Phase 2: Continuous Probe Loop, Circuit Breaker & CLI."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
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

    def test_nuclei_pass_advances_shard_cursor_sequentially(self):
        """Each nuclei pass must get the next shard so a hunt covers the whole
        corpus; non-nuclei passes must not consume a shard index."""
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "probe_state.json"
            shards: list[int | None] = []

            def fake_exec(item_id, target, angle_overrides=None, **_kw):
                shards.append((angle_overrides or {}).get("shard_index"))
                return {
                    "ok": True, "blocked": False, "item_id": item_id, "target": target,
                    "incidents": {"created": [], "updated": [], "reopened": []},
                    "mitigated": [], "upgrade_requests": [],
                    "health_events": [{"status_code": 200, "latency_ms": 40}],
                }

            items = [
                {"id": "web-nuclei", "kind": "profile", "target_types": ["url"], "data": {"tool_id": "nuclei"}},
                {"id": "web-headers", "kind": "profile", "target_types": ["url"], "data": {"tool_id": "web-headers-tls"}},
            ]
            with unittest.mock.patch.object(
                probe_loop.arsenal_registry, "list_arsenal", return_value=items
            ):
                for _ in range(4):
                    probe_loop.run_probe_pass(
                        target="http://10.211.55.10:8080", state_path=state_file,
                        scope_policy=self._lab_policy(), executor=fake_exec,
                    )
            nuclei_shards = [s for s in shards if s is not None]
            self.assertEqual(nuclei_shards, [0, 1])  # two nuclei passes, consecutive shards
            self.assertIn(None, shards)  # the headers passes carried no shard index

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

    def test_cb_state_machine_mocked_clock_backoff_and_never_resets_opened_at(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            state_file = t / "probe_state.json"
            t0 = 1_700_000_000.0

            def slow_exec(item_id, target, **_kw):
                return {
                    "ok": True,
                    "blocked": False,
                    "item_id": item_id,
                    "target": target,
                    "incidents": {"created": [], "updated": [], "reopened": []},
                    "mitigated": [],
                    "upgrade_requests": [],
                    "health_events": [
                        {"status_code": 200, "latency_ms": 3500},
                        {"status_code": 200, "latency_ms": 3800},
                    ],
                }

            # 1. CLOSED -> OPEN at t0
            out1 = probe_loop.run_probe_pass(
                target="http://10.211.55.10:8080",
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=slow_exec,
                now=t0,
            )
            self.assertTrue(out1["circuit_open"])
            opened_at = out1["state"]["circuit_opened_at"]
            cooldown_until = out1["state"]["circuit_cooldown_until"]
            self.assertEqual(opened_at, t0)
            self.assertEqual(cooldown_until, t0 + 30.0)

            # 2. Repeated checks while OPEN MUST NOT overwrite opened_at or cooldown_until
            for delta, expected_rem in ((5.0, 25), (15.0, 15), (29.2, 1)):
                chk = probe_loop.run_probe_pass(
                    target="http://10.211.55.10:8080",
                    state_path=state_file,
                    scope_policy=self._lab_policy(),
                    executor=slow_exec,
                    now=t0 + delta,
                )
                self.assertTrue(chk["circuit_open"])
                self.assertEqual(chk["cooldown_remaining_s"], expected_rem)
                persisted = probe_loop.load_probe_state(state_file)
                self.assertEqual(persisted["circuit_opened_at"], opened_at)
                self.assertEqual(persisted["circuit_cooldown_until"], cooldown_until)

            # 3. Legacy state file with ISO circuit_tripped_at only (no opened_at/cooldown_until) never freezes at 30s
            legacy = probe_loop.default_probe_state()
            legacy.update({
                "circuit_open": True,
                "circuit_reason": "Target latency spike detected (6943ms > 3000ms).",
                "circuit_tripped_at": "2026-12-21T07:45:36Z",
                "circuit_opened_at": None,
                "circuit_tripped_epoch": None,
                "circuit_cooldown_until": None,
            })
            legacy_cb = probe_loop.get_circuit_breaker_status(legacy, now=1_797_839_200.0)
            self.assertEqual(legacy_cb["state"], "HALF-OPEN")
            self.assertEqual(legacy_cb["cooldown_remaining_s"], 0)

            # 4. At t0 + 30s -> HALF-OPEN runs lightweight health_prober; failure applies exponential backoff (60s -> 120s -> PAUSED)
            def failing_health_probe(target, **_kw):
                return {"ok": False, "status_code": 200, "latency_ms": 4500, "error": "Recovery probe slow (4500ms > 3000ms)", "url": target}

            r1 = probe_loop.run_probe_pass(
                target="http://10.211.55.10:8080",
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=slow_exec,
                health_prober=failing_health_probe,
                now=t0 + 30.0,
            )
            self.assertTrue(r1["circuit_open"])
            self.assertFalse(r1["manual_resume"])
            self.assertEqual(r1["retry_count"], 1)
            self.assertEqual(r1["cooldown_remaining_s"], 60)

            r2 = probe_loop.run_probe_pass(
                target="http://10.211.55.10:8080",
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=slow_exec,
                health_prober=failing_health_probe,
                now=t0 + 30.0 + 60.0,
            )
            self.assertTrue(r2["circuit_open"])
            self.assertFalse(r2["manual_resume"])
            self.assertEqual(r2["retry_count"], 2)
            self.assertEqual(r2["cooldown_remaining_s"], 120)

            # 3rd consecutive recovery failure hits max_retries=3 -> PAUSED (MANUAL RESUME)
            r3 = probe_loop.run_probe_pass(
                target="http://10.211.55.10:8080",
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=slow_exec,
                health_prober=failing_health_probe,
                now=t0 + 30.0 + 60.0 + 120.0,
            )
            self.assertTrue(r3["circuit_open"])
            self.assertTrue(r3["manual_resume"])
            self.assertEqual(probe_loop.get_circuit_breaker_status(r3["state"], now=t0 + 9999.0)["state"], "PAUSED")

            # 5. HALF-OPEN -> CLOSED when lightweight health probe succeeds
            st = probe_loop.load_probe_state(state_file)
            st.update({
                "circuit_manual_resume": False,
                "circuit_retry_count": 1,
                "circuit_opened_at": t0,
                "circuit_cooldown_until": t0 + 30.0,
            })
            probe_loop.save_probe_state(st, state_file)

            def ok_health_probe(target, **_kw):
                return {"ok": True, "status_code": 200, "latency_ms": 140, "error": None, "url": target}

            def ok_exec(item_id, target, **_kw):
                return {
                    "ok": True,
                    "blocked": False,
                    "item_id": item_id,
                    "target": target,
                    "incidents": {"created": [], "updated": [], "reopened": []},
                    "mitigated": [],
                    "upgrade_requests": [],
                    "health_events": [{"status_code": 200, "latency_ms": 150}],
                }

            rec = probe_loop.run_probe_pass(
                target="http://10.211.55.10:8080",
                state_path=state_file,
                scope_policy=self._lab_policy(),
                executor=ok_exec,
                health_prober=ok_health_probe,
                now=t0 + 35.0,
            )
            self.assertTrue(rec["ok"])
            self.assertFalse(rec["circuit_open"])
            self.assertEqual(rec["state"]["circuit_retry_count"], 0)
            self.assertIsNone(rec["state"]["circuit_opened_at"])


if __name__ == "__main__":
    unittest.main()
