"""Active Probing Arsenal Registry for Frugal V1 (stdlib-only).

Honors ADR-008:
  - `arsenal/default/{profiles,probes,chains}` is pristine & git-tracked.
  - `arsenal/live/{profiles,probes,chains}` is gitignored runtime state,
    automatically seeded from `arsenal/default/` on first load without ever
    overwriting promoted upgrades.
"""
from __future__ import annotations

import ast
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402

KINDS = ("profile", "probe", "chain")
KIND_TO_SUBDIR = {
    "profile": "profiles",
    "probe": "probes",
    "chain": "chains",
}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ensure_live_arsenal(
    default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    live_dir: Path = config.ARSENAL_LIVE_DIR,
) -> Path:
    """Seed missing default profiles, probes, and chains into `arsenal/live/`."""
    for subdir in KIND_TO_SUBDIR.values():
        src_sub = default_dir / subdir
        dst_sub = live_dir / subdir
        dst_sub.mkdir(parents=True, exist_ok=True)
        if not src_sub.exists():
            continue
        for src_file in sorted(src_sub.iterdir()):
            if not src_file.is_file() or src_file.name.startswith("."):
                continue
            dst_file = dst_sub / src_file.name
            if not dst_file.exists():
                shutil.copy2(src_file, dst_file)
    return live_dir


def _extract_probe_meta(probe_path: Path) -> dict:
    """Safely extract `PROBE_META` literal dict from a Python probe via AST."""
    meta = {
        "id": probe_path.stem,
        "kind": "probe",
        "version": "1.0.0",
        "target_types": ["url"],
        "description": "",
        "angle_summary": "custom python probe",
    }
    try:
        tree = ast.parse(probe_path.read_text())
    except (OSError, SyntaxError):
        return meta
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "PROBE_META":
                    try:
                        parsed = ast.literal_eval(node.value)
                        if isinstance(parsed, dict):
                            meta.update(parsed)
                    except (ValueError, SyntaxError):
                        pass
    return meta


def _summarize_angle(data: dict) -> str:
    if data.get("angle_summary"):
        return str(data["angle_summary"])
    angle = data.get("angle")
    if isinstance(angle, dict):
        parts = []
        if angle.get("name"):
            parts.append(str(angle["name"]))
        if angle.get("methods"):
            parts.append(f"methods={','.join(angle['methods'])}")
        if angle.get("jitter_ms"):
            parts.append(f"jitter={angle['jitter_ms']}ms")
        if angle.get("max_rps"):
            parts.append(f"max_rps={angle['max_rps']}")
        if parts:
            return "; ".join(parts)
    if data.get("kind") == "chain" and isinstance(data.get("steps"), list):
        step_ids = [str(s.get("item_id", "?")) for s in data["steps"]]
        return " -> ".join(step_ids)
    return "default"


def validate_chain_schema(chain_data: dict) -> list[str]:
    """Validate a declarative multi-tool chain JSON object."""
    errors: list[str] = []
    if not isinstance(chain_data, dict):
        return ["Chain must be a JSON object."]
    if not chain_data.get("id") or not isinstance(chain_data.get("id"), str):
        errors.append("Chain missing string 'id'.")
    if chain_data.get("kind") != "chain":
        errors.append("Chain 'kind' must be 'chain'.")
    steps = chain_data.get("steps")
    if not isinstance(steps, list) or not steps:
        errors.append("Chain must define a non-empty 'steps' list.")
        return errors
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            errors.append(f"Step {idx} must be a JSON object.")
            continue
        for req in ("step_id", "item_id", "kind"):
            if not step.get(req):
                errors.append(f"Step {idx} missing required field '{req}'.")
        if step.get("kind") not in ("profile", "probe"):
            errors.append(f"Step {idx} kind must be 'profile' or 'probe'.")
    return errors


def _determine_source(live_file: Path, subdir: str, default_dir: Path) -> str:
    default_file = default_dir / subdir / live_file.name
    if not default_file.exists():
        return "upgraded"
    try:
        return "default" if _sha256_file(live_file) == _sha256_file(default_file) else "upgraded"
    except OSError:
        return "upgraded"


def _load_item(live_file: Path, kind: str, default_dir: Path) -> dict | None:
    subdir = KIND_TO_SUBDIR[kind]
    source = _determine_source(live_file, subdir, default_dir)

    if kind == "probe":
        meta = _extract_probe_meta(live_file)
        return {
            "id": str(meta.get("id") or live_file.stem),
            "kind": "probe",
            "source": source,
            "target_types": list(meta.get("target_types") or ["url"]),
            "angle_summary": _summarize_angle(meta),
            "version": str(meta.get("version") or "1.0.0"),
            "description": str(meta.get("description") or ""),
            "path": str(live_file),
            "data": meta,
        }

    try:
        data = json.loads(live_file.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None

    return {
        "id": str(data.get("id") or live_file.stem),
        "kind": kind,
        "source": source,
        "target_types": list(data.get("target_types") or []),
        "angle_summary": _summarize_angle(data),
        "version": str(data.get("version") or "1.0.0"),
        "description": str(data.get("description") or ""),
        "path": str(live_file),
        "data": data,
    }


def list_arsenal(
    kind: str | None = None,
    *,
    default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    live_dir: Path = config.ARSENAL_LIVE_DIR,
) -> list[dict]:
    """List active arsenal items from `arsenal/live/` (auto-seeding missing defaults)."""
    ensure_live_arsenal(default_dir=default_dir, live_dir=live_dir)
    selected_kinds = (kind,) if kind in KIND_TO_SUBDIR else KINDS

    items: list[dict] = []
    for k in selected_kinds:
        subdir = KIND_TO_SUBDIR[k]
        folder = live_dir / subdir
        if not folder.exists():
            continue
        pattern = "*.py" if k == "probe" else "*.json"
        for fpath in sorted(folder.glob(pattern)):
            if fpath.name.startswith("."):
                continue
            item = _load_item(fpath, k, default_dir)
            if item is not None:
                items.append(item)
    return items


def get_arsenal_item(
    item_id: str,
    *,
    default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    live_dir: Path = config.ARSENAL_LIVE_DIR,
) -> dict | None:
    """Look up a single active arsenal item by ID."""
    for item in list_arsenal(default_dir=default_dir, live_dir=live_dir):
        if item["id"] == item_id:
            return item
    return None
