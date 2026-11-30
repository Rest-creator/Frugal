"""Unit tests for Phase 5: Multi-Layer Lab Adapters & Cross-Layer Defense Matrix."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "prober" / "adapters"))

import cross_layer  # noqa: E402
import suricata_eve  # noqa: E402
import wazuh_alerts  # noqa: E402

FIXTURES = ROOT / "prober" / "fixtures"
CLI = ROOT / "frugal_cli.py"


class TestPhase5CrossLayer(unittest.TestCase):
    def test_suricata_eve_adapter_detects_distributed_ssh_and_stays_quiet_on_benign(self):
        dist = suricata_eve.evaluate_suricata_eve(
            eve_path=FIXTURES / "lab_distributed_ssh_eve.json",
            dest_port=22,
        )
        self.assertTrue(dist["available"])
        self.assertTrue(dist["alerted"])
        self.assertEqual(dist["matched_sids"], [1000001])

        benign = suricata_eve.evaluate_suricata_eve(
            eve_path=FIXTURES / "lab_benign_eve.json",
            dest_port=22,
        )
        self.assertTrue(benign["available"])
        self.assertFalse(benign["alerted"])

    def test_wazuh_adapter_reproduces_finding_002_gap(self):
        # Single-IP control triggers rule 5551 + 5763 (escalated)
        single = wazuh_alerts.evaluate_wazuh_alerts(
            alerts_path=FIXTURES / "lab_single_ip_wazuh_alerts.json",
        )
        self.assertTrue(single["available"])
        self.assertTrue(single["alerted"])
        self.assertIn("5763", single["escalated_rule_ids"])

        # Distributed attack logs 9x rule 5760 only, 0x escalated correlation -> Finding #002
        dist = wazuh_alerts.evaluate_wazuh_alerts(
            alerts_path=FIXTURES / "lab_distributed_ssh_wazuh_alerts.json",
        )
        self.assertTrue(dist["available"])
        self.assertFalse(dist["alerted"])
        self.assertEqual(dist["raw_attempt_count"], 9)
        self.assertIn("MISSED escalation", dist["detail"])

    def test_cross_layer_matrix_highlights_wazuh_blind_spot_on_distributed_ssh(self):
        rows = cross_layer.evaluate_cross_layer_matrix(live_lab=False)
        by_id = {r["scenario_id"]: r for r in rows}

        # Single-IP: all 3 layers covered
        self.assertEqual(by_id["SCEN-001-single-ip-ssh"]["blind_layers"], [])

        # Distributed SSH: Suricata covered, Wazuh is BLIND SPOT
        dist_row = by_id["SCEN-002-distributed-ssh"]
        self.assertEqual(dist_row["layers"]["suricata_nids"]["verdict"], "COVERED")
        self.assertEqual(dist_row["layers"]["wazuh_hids"]["verdict"], "BLIND SPOT")
        self.assertIn("wazuh_hids", dist_row["blind_layers"])

        # Benign: all 3 layers covered (0 false positives)
        self.assertEqual(by_id["SCEN-003-benign-ssh"]["blind_layers"], [])

    def test_cli_matrix_command_outputs_json_and_table(self):
        proc = subprocess.run([sys.executable, str(CLI), "matrix", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = json.loads(proc.stdout)
        self.assertEqual(len(rows), 3)

        table = subprocess.run([sys.executable, str(CLI), "matrix"], capture_output=True, text=True)
        self.assertEqual(table.returncode, 0, table.stderr)
        self.assertIn("Cross-Layer Defense Matrix", table.stdout)
        self.assertIn("SCEN-002-distributed-ssh", table.stdout)


if __name__ == "__main__":
    unittest.main()
