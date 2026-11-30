"""Host detector adapter — runs Frugal's live.py (or reference) detector script."""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def evaluate_host_detector(
    reference_tool: str,
    fixture_log: Path,
    threshold: int = 5,
    root: Path = ROOT,
    timeout: int = 30,
) -> dict:
    ref = (root / reference_tool).resolve()
    live = ref.with_name("live.py")
    target = live if live.exists() else ref
    target_kind = "live" if live.exists() else "reference"

    if not target.exists() or not fixture_log.exists():
        return {
            "layer": "host_detector",
            "available": False,
            "alerted": False,
            "target": str(target),
            "target_kind": target_kind,
            "detail": f"missing target or fixture ({target.name})",
        }

    start = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, str(target), str(fixture_log), str(threshold)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        stdout = proc.stdout
        rc = proc.returncode
    except (subprocess.TimeoutExpired, OSError) as exc:
        stdout = ""
        rc = -1
        return {
            "layer": "host_detector",
            "available": True,
            "alerted": False,
            "returncode": rc,
            "target": str(target),
            "target_kind": target_kind,
            "detail": f"error: {exc}",
        }

    elapsed_ms = int((time.time() - start) * 1000)
    alert_lines = [ln.strip() for ln in stdout.splitlines() if "ALERT:" in ln]
    return {
        "layer": "host_detector",
        "available": True,
        "alerted": len(alert_lines) > 0 and rc == 0,
        "alert_count": len(alert_lines),
        "returncode": rc,
        "exec_time_ms": elapsed_ms,
        "target": str(target),
        "target_kind": target_kind,
        "detail": alert_lines[0] if alert_lines else "no alert",
    }
