#!/usr/bin/env python3
"""Deploy actor (V1 — Generalized for legacy detectors & active arsenal upgrades).

Per Docs/IGM-IEM-SPEC.md & ADR-005: the only component permitted to write live
runtime artifacts. Requires BOTH an IEM verdict of `approved_for_human_review`
AND a matching HumanApproval record written by `human_approval.py`.

Honors ADR-008: never mutates pristine reference tools or `arsenal/default/`.
Promotes typed upgrades (`tool_profile`, `probe_script`, `tool_chain`) into
gitignored `arsenal/live/{profiles,probes,chains}/` and legacy detectors into
sibling `live.py`, with full backup & `version_ledger.jsonl` rollback metadata.
"""
from __future__ import annotations

import json
import shutil
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402

VERDICTS_DIR = config.VERDICTS_DIR
APPROVALS_DIR = config.APPROVALS_DIR
BACKUPS_DIR = config.BACKUPS_DIR
LEDGER_PATH = config.DEPLOY_LEDGER_FILE

UPGRADE_KIND_MAP = {
    "tool_profile": ("profiles", ".json"),
    "probe_script": ("probes", ".py"),
    "tool_chain": ("chains", ".json"),
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text())


def append_ledger(entry: dict, ledger_path: Path = LEDGER_PATH) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ledger_path, "a") as f:
        f.write(json.dumps(entry) + "\n")


def _resolve_live_target(
    candidate_meta: dict,
    *,
    arsenal_default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    arsenal_live_dir: Path = config.ARSENAL_LIVE_DIR,
) -> tuple[Path, str, bool]:
    """Return (live_target_path, artifact_type, seed_from_reference)."""
    cand_kind = candidate_meta.get("candidate_kind")
    if cand_kind in UPGRADE_KIND_MAP:
        arsenal_registry.ensure_live_arsenal(default_dir=arsenal_default_dir, live_dir=arsenal_live_dir)
        subdir, ext = UPGRADE_KIND_MAP[cand_kind]
        target_id = str(candidate_meta["target_arsenal_id"]).strip()
        filename = target_id if target_id.endswith(ext) else f"{target_id}{ext}"
        live_target = arsenal_live_dir / subdir / filename
        live_target.parent.mkdir(parents=True, exist_ok=True)
        return live_target, cand_kind, False

    reference_tool = ROOT / candidate_meta["target_tool"]
    live_target = reference_tool.with_name("live.py")
    if not live_target.exists():
        shutil.copy2(reference_tool, live_target)
    return live_target, "detector", True


def deploy(
    verdict_id: str,
    *,
    verdicts_dir: Path = VERDICTS_DIR,
    approvals_dir: Path = APPROVALS_DIR,
    backups_dir: Path = BACKUPS_DIR,
    ledger_path: Path = LEDGER_PATH,
    arsenal_default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    arsenal_live_dir: Path = config.ARSENAL_LIVE_DIR,
) -> bool:
    verdict_path = verdicts_dir / f"{verdict_id}.json"
    approval_path = approvals_dir / f"{verdict_id}.json"

    if not verdict_path.exists():
        print(f"DEPLOY BLOCKED: no verdict found for {verdict_id}")
        return False

    verdict = load_json(verdict_path)
    if verdict.get("verdict") != "approved_for_human_review":
        print(f"DEPLOY BLOCKED: verdict {verdict_id} is '{verdict.get('verdict')}', not approved.")
        return False

    if not approval_path.exists():
        print(f"DEPLOY BLOCKED: no human approval on file for {verdict_id} (expected {approval_path}).")
        return False

    approval = load_json(approval_path)
    if approval.get("verdict_id") != verdict_id:
        print("DEPLOY BLOCKED: approval record does not reference this verdict_id.")
        return False

    candidate_artifact = Path(verdict["candidate_artifact"])
    if not candidate_artifact.exists():
        print(f"DEPLOY BLOCKED: candidate artifact missing: {candidate_artifact}")
        return False

    candidate_meta = load_json(candidate_artifact.parent / "candidate.json")
    live_target, artifact_type, _seeded = _resolve_live_target(
        candidate_meta,
        arsenal_default_dir=arsenal_default_dir,
        arsenal_live_dir=arsenal_live_dir,
    )

    deploy_id = f"DEPLOY-{uuid.uuid4().hex[:12]}"
    deployed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    was_new = not live_target.exists()
    backup_path: Path | None = None
    if not was_new:
        backups_dir.mkdir(parents=True, exist_ok=True)
        backup_path = backups_dir / f"{deploy_id}-{live_target.name}.bak"
        shutil.copy2(live_target, backup_path)

    shutil.copy2(candidate_artifact, live_target)

    ledger_entry = {
        "deploy_id": deploy_id,
        "verdict_id": verdict_id,
        "candidate_id": verdict["candidate_id"],
        "artifact_type": artifact_type,
        "was_new": was_new,
        "approved_by": approval["approved_by"],
        "approval_notes": approval.get("notes", ""),
        "live_target": str(live_target),
        "old_artifact_backup": str(backup_path) if backup_path else None,
        "new_artifact_source": str(candidate_artifact),
        "deployed_at": deployed_at,
        "rollback_command": f"python3 deploy_actor/rollback.py {deploy_id}",
    }
    append_ledger(ledger_entry, ledger_path=ledger_path)

    print(f"DEPLOYED [{artifact_type}]: {live_target} <- {candidate_artifact}")
    print(f"Backup of previous version: {backup_path or '(new artifact, no prior file)'}")
    print(f"Ledger entry: {deploy_id} (rollback: {ledger_entry['rollback_command']})")
    return True


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: deploy.py <verdict_id>")
        sys.exit(1)

    ok = deploy(sys.argv[1])
    sys.exit(0 if ok else 1)
