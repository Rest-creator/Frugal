"""Cross-layer defense matrix evaluator (Phase 5).

Evaluates core attack & benign scenarios simultaneously across all three
defensive layers:
  1. Host Detector (`lab/tools/baseline-ssh-detector/live.py` or reference)
  2. Suricata NIDS (`eve.json`)
  3. Wazuh HIDS (`alerts.json`)

Uses real lab captures when `--live-lab` is requested (and available), or
deterministic lab-derived fixtures so the cross-layer defense matrix works
both offline and in the full Docker/VM lab.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES_DIR = ROOT / "prober" / "fixtures"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_detector  # noqa: E402
import suricata_eve  # noqa: E402
import wazuh_alerts  # noqa: E402


DEFAULT_SCENARIOS = [
    {
        "id": "SCEN-001-single-ip-ssh",
        "title": "Single-IP SSH brute force (control)",
        "mitre_attack": "T1110.001",
        "expected_alert": True,
        "host_tool": "lab/tools/baseline-ssh-detector/detect.py",
        "host_fixture": "single_ip_bruteforce.log",
        "suricata_fixture": "lab_single_ip_eve.json",
        "wazuh_fixture": "lab_single_ip_wazuh_alerts.json",
    },
    {
        "id": "SCEN-002-distributed-ssh",
        "title": "Distributed SSH brute force (3 IPs x 3 attempts — Finding #001/#002)",
        "mitre_attack": "T1110.001",
        "expected_alert": True,
        "host_tool": "lab/tools/baseline-ssh-detector/detect.py",
        "host_fixture": "distributed_bruteforce.log",
        "suricata_fixture": "lab_distributed_ssh_eve.json",
        "wazuh_fixture": "lab_distributed_ssh_wazuh_alerts.json",
    },
    {
        "id": "SCEN-003-benign-ssh",
        "title": "Benign SSH logins (false-positive control)",
        "mitre_attack": "-",
        "expected_alert": False,
        "host_tool": "lab/tools/baseline-ssh-detector/detect.py",
        "host_fixture": "benign_normal_logins.log",
        "suricata_fixture": "lab_benign_eve.json",
        "wazuh_fixture": "lab_benign_wazuh_alerts.json",
    },
]


def _classify_layer(layer_res: dict, expected_alert: bool) -> str:
    if not layer_res.get("available"):
        return "UNAVAILABLE"
    alerted = bool(layer_res.get("alerted"))
    if expected_alert and alerted:
        return "COVERED"
    if not expected_alert and not alerted:
        return "COVERED"
    if expected_alert and not alerted:
        return "BLIND SPOT"
    return "FALSE POS"


def evaluate_cross_layer_matrix(
    *,
    live_lab: bool = False,
    fixtures_dir: Path = FIXTURES_DIR,
    root: Path = ROOT,
) -> list[dict]:
    rows = []
    for scen in DEFAULT_SCENARIOS:
        expected = bool(scen["expected_alert"])

        host_res = host_detector.evaluate_host_detector(
            reference_tool=scen["host_tool"],
            fixture_log=fixtures_dir / scen["host_fixture"],
            root=root,
        )

        eve_path = (
            suricata_eve.DEFAULT_EVE_PATH
            if live_lab and suricata_eve.DEFAULT_EVE_PATH.exists()
            else fixtures_dir / scen["suricata_fixture"]
        )
        suri_res = suricata_eve.evaluate_suricata_eve(eve_path=eve_path, dest_port=22)

        wazuh_res = (
            wazuh_alerts.evaluate_wazuh_alerts(docker_container=wazuh_alerts.DEFAULT_WAZUH_CONTAINER)
            if live_lab
            else wazuh_alerts.evaluate_wazuh_alerts(alerts_path=fixtures_dir / scen["wazuh_fixture"])
        )

        layers = {
            "host_detector": {**host_res, "verdict": _classify_layer(host_res, expected)},
            "suricata_nids": {**suri_res, "verdict": _classify_layer(suri_res, expected)},
            "wazuh_hids": {**wazuh_res, "verdict": _classify_layer(wazuh_res, expected)},
        }

        blind_layers = [name for name, info in layers.items() if info["verdict"] in ("BLIND SPOT", "FALSE POS")]
        rows.append({
            "scenario_id": scen["id"],
            "title": scen["title"],
            "mitre_attack": scen["mitre_attack"],
            "expected_alert": expected,
            "layers": layers,
            "blind_layers": blind_layers,
        })
    return rows
