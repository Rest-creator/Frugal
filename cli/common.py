"""Shared helpers for Frugal CLI subcommands."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import frugal_tui as tui  # noqa: E402


def run_passthrough(cmd: list[str]) -> int:
    proc = subprocess.run(cmd, cwd=str(ROOT))
    return proc.returncode


def load_report_data() -> dict:
    reporter_dir = str(ROOT / "reporter")
    if reporter_dir not in sys.path:
        sys.path.insert(0, reporter_dir)
    import loophole_report  # noqa: E402

    return loophole_report.build_report()


def coverage_badge_text(report: dict) -> str:
    c = report["coverage"]
    if not c["has_scan"]:
        return "no scan yet"
    return f"{c['attacks_caught']}/{c['attacks_total']} covered · {c['open_loopholes']} loopholes"


def section_header(title: str) -> None:
    print()
    print(f"  {tui.style('Frugal', f'1;{tui.EMERALD}')}  {tui.style('·', tui.DIM_DARK)}  {tui.style(title, tui.WHITE_BOLD)}")
    print(f"  {tui.style('-' * 56, tui.DIM_DARK)}")


def load_v1_runtime_summary() -> dict:
    """Summarize target scope, incident ledger counts, arsenal items, and upgrade requests."""
    import json
    import config
    import scope
    from arsenal import registry as arsenal_registry
    from reporter import incident_ledger

    policy = scope.load_scope(config.SCOPE_FILE)
    open_incidents = incident_ledger.query_incidents(status="open", ledger_path=config.INCIDENTS_LEDGER_FILE)
    sev_counts = {s: 0 for s in incident_ledger.VALID_SEVERITIES}
    for inc in open_incidents:
        sev = inc.get("severity", "medium")
        if sev in sev_counts:
            sev_counts[sev] += 1

    arsenal_items = arsenal_registry.list_arsenal()
    upgrades = []
    if config.CANDIDATES_DIR.exists():
        for p in sorted(config.CANDIDATES_DIR.glob("UPGRADE_REQUEST-*.json")):
            try:
                data = json.loads(p.read_text())
                if isinstance(data, dict) and data.get("status", "open") == "open":
                    upgrades.append(data)
            except (OSError, json.JSONDecodeError):
                continue

    return {
        "scope_configured": policy is not None,
        "scope_hosts": len((policy or {}).get("allowlisted_hosts", [])),
        "scope_cidrs": len((policy or {}).get("allowlisted_cidrs", [])),
        "scope_urls": len((policy or {}).get("allowlisted_urls", [])),
        "open_incidents_total": len(open_incidents),
        "open_incidents_by_severity": sev_counts,
        "arsenal_total": len(arsenal_items),
        "open_upgrade_requests": upgrades,
    }
