#!/usr/bin/env python3
"""Rollback (V1). Deploy-actor-only operation, logged the same way as a
forward deployment (ARCHITECTURE.md §6).

Restores overwritten artifacts from `old_artifact_backup`, or cleanly removes
newly created arsenal upgrade files (`was_new=True`) and logs the rollback.

Usage: rollback.py <deploy_id>
"""
from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402

LEDGER_PATH = config.DEPLOY_LEDGER_FILE


def find_entry(deploy_id: str, ledger_path: Path = LEDGER_PATH) -> dict | None:
    if not ledger_path.exists():
        return None
    for line in ledger_path.read_text().splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if entry.get("deploy_id") == deploy_id:
            return entry
    return None


def rollback(deploy_id: str, *, ledger_path: Path = LEDGER_PATH) -> bool:
    entry = find_entry(deploy_id, ledger_path=ledger_path)
    if entry is None:
        print(f"ROLLBACK BLOCKED: no ledger entry found for {deploy_id}")
        return False

    live_target = Path(entry["live_target"])
    backup_raw = entry.get("old_artifact_backup")
    was_new = bool(entry.get("was_new"))

    if was_new and not backup_raw:
        if live_target.exists():
            live_target.unlink()
        action = "removed_new_artifact"
        restored_from = None
    else:
        if not backup_raw:
            print(f"ROLLBACK BLOCKED: no backup recorded for {deploy_id}")
            return False
        backup_path = Path(backup_raw)
        if not backup_path.exists():
            print(f"ROLLBACK BLOCKED: backup missing: {backup_path}")
            return False
        live_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(backup_path, live_target)
        action = "restored_backup"
        restored_from = str(backup_path)

    rollback_record = {
        "rollback_of_deploy_id": deploy_id,
        "artifact_type": entry.get("artifact_type", "detector"),
        "action": action,
        "live_target": str(live_target),
        "restored_from": restored_from,
        "rolled_back_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(ledger_path, "a") as f:
        f.write(json.dumps({"rollback": rollback_record}) + "\n")

    print(f"ROLLED BACK [{action}]: {live_target}")
    print(json.dumps(rollback_record, indent=2))
    return True


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: rollback.py <deploy_id>")
        sys.exit(1)

    ok = rollback(sys.argv[1])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
