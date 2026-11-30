"""Suricata NIDS adapter — parses Suricata `eve.json` alert events (JSONL).

Supports both live lab capture (`lab/suricata/output/eve.json`) and replay
fixtures for deterministic cross-layer verification.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_EVE_PATH = ROOT / "lab" / "suricata" / "output" / "eve.json"


def evaluate_suricata_eve(
    eve_path: Path = DEFAULT_EVE_PATH,
    signature_ids: set[int] | None = None,
    dest_port: int | None = None,
) -> dict:
    if not eve_path.exists():
        return {
            "layer": "suricata_nids",
            "available": False,
            "alerted": False,
            "alert_count": 0,
            "matched_sids": [],
            "source": str(eve_path),
            "detail": "eve.json not present (lab not running)",
        }

    matched_alerts = []
    matched_sids: set[int] = set()
    for line in eve_path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("event_type") != "alert":
            continue
        alert = rec.get("alert") or {}
        sid = alert.get("signature_id")
        if signature_ids is not None and sid not in signature_ids:
            continue
        if dest_port is not None and rec.get("dest_port") != dest_port:
            continue
        matched_alerts.append({
            "sid": sid,
            "signature": alert.get("signature", ""),
            "src_ip": rec.get("src_ip"),
            "dest_ip": rec.get("dest_ip"),
            "dest_port": rec.get("dest_port"),
        })
        if isinstance(sid, int):
            matched_sids.add(sid)

    detail = (
        f"{len(matched_alerts)} alert(s) (sid={sorted(matched_sids)})"
        if matched_alerts
        else "0 matching Suricata alerts"
    )
    return {
        "layer": "suricata_nids",
        "available": True,
        "alerted": len(matched_alerts) > 0,
        "alert_count": len(matched_alerts),
        "matched_sids": sorted(matched_sids),
        "sample_alerts": matched_alerts[:5],
        "source": str(eve_path),
        "detail": detail,
    }
