"""Wazuh HIDS adapter — parses Wazuh `alerts.json` (JSONL) from file or Docker.

Distinguishes between:
  - Per-attempt low-level alerts (e.g. rule 5760, level 5)
  - Escalated correlation / brute-force alerts (level >= 10, or rule IDs
    5551/5710/5712/5716/5720/5763, or custom local_rules >= 100000)

This directly captures Finding #002: Wazuh's default ruleset logs 9x rule 5760
for distributed SSH brute-force but fires 0x escalated correlation alerts.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

ESCALATED_SSH_RULE_IDS = {"5551", "5710", "5712", "5716", "5720", "5763"}
DEFAULT_WAZUH_CONTAINER = "single-node-wazuh.manager-1"
DEFAULT_WAZUH_LOG_PATH = "/var/ossec/logs/alerts/alerts.json"


def _read_wazuh_lines(alerts_path: Path | None = None, docker_container: str | None = None) -> tuple[bool, list[str], str]:
    if alerts_path is not None and alerts_path.exists():
        return True, alerts_path.read_text(errors="ignore").splitlines(), str(alerts_path)

    if docker_container:
        try:
            proc = subprocess.run(
                ["docker", "exec", docker_container, "cat", DEFAULT_WAZUH_LOG_PATH],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode == 0:
                return True, proc.stdout.splitlines(), f"docker://{docker_container}{DEFAULT_WAZUH_LOG_PATH}"
            return False, [], f"docker exec failed ({proc.returncode}): {proc.stderr.strip()[:120]}"
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, [], f"docker unavailable: {exc}"

    return False, [], "alerts.json not present (Wazuh manager not connected)"


def evaluate_wazuh_alerts(
    alerts_path: Path | None = None,
    docker_container: str | None = None,
    min_escalated_level: int = 10,
    escalated_rule_ids: set[str] | None = None,
    agent_name: str | None = None,
) -> dict:
    ok, lines, source = _read_wazuh_lines(alerts_path=alerts_path, docker_container=docker_container)
    if not ok:
        return {
            "layer": "wazuh_hids",
            "available": False,
            "alerted": False,
            "escalated_count": 0,
            "raw_attempt_count": 0,
            "escalated_rule_ids": [],
            "source": source,
            "detail": source,
        }

    target_rules = escalated_rule_ids if escalated_rule_ids is not None else ESCALATED_SSH_RULE_IDS
    escalated = []
    raw_attempts = 0
    seen_escalated_ids: set[str] = set()

    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if agent_name and (rec.get("agent") or {}).get("name") != agent_name:
            continue

        rule = rec.get("rule") or {}
        rid = str(rule.get("id", ""))
        level = int(rule.get("level", 0) or 0)
        is_custom_high = rid.isdigit() and int(rid) >= 100000 and level >= 7

        if rid == "5760":
            raw_attempts += 1

        if rid in target_rules or level >= min_escalated_level or is_custom_high:
            escalated.append({
                "rule_id": rid,
                "level": level,
                "description": rule.get("description", ""),
                "srcip": (rec.get("data") or {}).get("srcip"),
                "dstuser": (rec.get("data") or {}).get("dstuser"),
            })
            seen_escalated_ids.add(rid)

    if escalated:
        detail = f"{len(escalated)} escalated alert(s) (rules={sorted(seen_escalated_ids)})"
    elif raw_attempts:
        detail = f"MISSED escalation: {raw_attempts}x rule 5760 only, 0x brute-force correlation"
    else:
        detail = "0 escalated alerts"

    return {
        "layer": "wazuh_hids",
        "available": True,
        "alerted": len(escalated) > 0,
        "escalated_count": len(escalated),
        "raw_attempt_count": raw_attempts,
        "escalated_rule_ids": sorted(seen_escalated_ids),
        "sample_alerts": escalated[:5],
        "source": source,
        "detail": detail,
    }
