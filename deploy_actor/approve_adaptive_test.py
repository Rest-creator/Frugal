#!/usr/bin/env python3
"""Human-gated promotion of an adaptive benchmark test into benchmarks/adaptive/.

Per ARCHITECTURE.md §4 and Docs/IGM-IEM-SPEC.md: Frugal (Prober or IGM) may
propose a new adaptive test after discovering a loophole, but NEVER writes
directly to benchmarks/adaptive/. A human reviews and runs this script to
promote a probe or adaptive_test_proposal.json into the adaptive test suite
that IEM evaluates against.

Usage:
  python3 deploy_actor/approve_adaptive_test.py <proposal-or-probe.json> \
      --by <your-name> --notes "rationale"
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ADAPTIVE_DIR = ROOT / "benchmarks" / "adaptive"


def promote_adaptive_test(
    source_path: Path,
    approved_by: str,
    notes: str = "",
    adaptive_dir: Path = DEFAULT_ADAPTIVE_DIR,
) -> Path:
    source_path = source_path.resolve()
    if not source_path.exists():
        raise FileNotFoundError(f"Proposal/probe file not found: {source_path}")

    raw = json.loads(source_path.read_text())

    # Accept either a prober/probes/PROBE-*.json or an adaptive_test_proposal.json
    raw_id = raw["id"]
    adaptive_id = raw_id if raw_id.startswith("ADAPT-") else f"ADAPT-{raw_id}"

    # Resolve fixture log path (relative to proposal parent, prober/, or repo root)
    fixture_rel = raw["fixture_log"]
    candidates = [
        source_path.parent / fixture_rel,
        source_path.parent.parent / fixture_rel,
        ROOT / "prober" / fixture_rel,
        ROOT / fixture_rel,
    ]
    fixture_src = next((p.resolve() for p in candidates if p.exists()), None)
    if fixture_src is None:
        raise FileNotFoundError(f"Could not locate fixture_log '{fixture_rel}' referenced by {source_path}")

    if "expected" in raw and isinstance(raw["expected"], dict) and "must_alert" in raw["expected"]:
        must_alert = bool(raw["expected"]["must_alert"])
    elif "expected_alert" in raw:
        must_alert = bool(raw["expected_alert"])
    else:
        raise ValueError("Source must specify either 'expected.must_alert' or 'expected_alert'.")

    fixtures_dir = adaptive_dir / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)

    dest_fixture = fixtures_dir / fixture_src.name
    shutil.copy2(fixture_src, dest_fixture)

    approved_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    adaptive_record = {
        "id": adaptive_id,
        "description": raw.get("description") or raw.get("title") or adaptive_id,
        "target_tool": raw.get("target_tool", "lab/tools/baseline-ssh-detector/detect.py"),
        "fixture_log": f"fixtures/{dest_fixture.name}",
        "threshold": int(raw.get("threshold", 5)),
        "source_ref": str(source_path.relative_to(ROOT)) if source_path.is_relative_to(ROOT) else str(source_path),
        "mitre_attack": raw.get("mitre_attack"),
        "expected": {
            "must_alert": must_alert,
        },
        "approval": {
            "approved_by": approved_by,
            "approved_at": approved_at,
            "notes": notes,
        },
    }

    out_path = adaptive_dir / f"{adaptive_id}.json"
    out_path.write_text(json.dumps(adaptive_record, indent=2) + "\n")
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Promote a human-reviewed adaptive test into benchmarks/adaptive/.")
    parser.add_argument("source", type=Path, help="Path to probe JSON or adaptive_test_proposal.json")
    parser.add_argument("--by", required=True, help="Human reviewer name/handle")
    parser.add_argument("--notes", default="", help="Approval notes")
    args = parser.parse_args(argv)

    try:
        out_path = promote_adaptive_test(args.source, approved_by=args.by, notes=args.notes)
    except (FileNotFoundError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"ADAPTIVE TEST PROMOTION BLOCKED: {exc}")
        return 1

    print(f"Promoted adaptive benchmark: {out_path}")
    print(out_path.read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
