"""`frugal incidents` subcommand for the deduplicated incident report ledger."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import config
import frugal_tui as tui

from .common import ROOT, section_header


def cmd_incidents(args: argparse.Namespace) -> int:
    reporter_dir = str(ROOT / "reporter")
    if reporter_dir not in sys.path:
        sys.path.insert(0, reporter_dir)
    import incident_ledger  # noqa: E402

    ledger_path = Path(args.ledger) if args.ledger else config.INCIDENTS_LEDGER_FILE
    md_out = Path(args.md_out) if args.md_out else config.INCIDENTS_MD_FILE

    records = incident_ledger.query_incidents(
        status=args.status,
        severity=args.severity,
        target=args.target,
        ledger_path=ledger_path,
    )

    if args.export_md:
        exported = incident_ledger.render_markdown(output_path=md_out, ledger_path=ledger_path)
        if not args.json:
            print(f"Exported Markdown report: {exported}")

    if args.json:
        print(json.dumps(records, indent=2))
        return 0

    section_header(f"Incident Report Ledger  ·  {len(records)} matching")
    if not records:
        print(f"  {tui.style('No incidents match the current filter.', tui.DIM)}")
        print()
        return 0

    header = (
        f"  {'ID':<16}  {'STATUS':<13}  {'SEV':<8}  {'CNT':>3}  "
        f"{'TOOL':<18}  {'LAST SEEN':<20}  {'TITLE'}"
    )
    print(tui.style(header, tui.DIM))
    for r in records:
        inc_id = r["incident_id"]
        status = r.get("status", "open").upper()
        sev = r.get("severity", "medium").upper()
        cnt = int(r.get("occurrence_count", 1))
        tool_id = str(r.get("tool_id", "-"))[:18]
        last_seen = str(r.get("last_seen", "-"))[:20]
        title = str(r.get("title", ""))
        print(
            f"  {tui.style(f'{inc_id:<16}', tui.WHITE)}  {status:<13}  {sev:<8}  {cnt:>3}  "
            f"{tool_id:<18}  {tui.style(f'{last_seen:<20}', tui.DIM)}  {title}"
        )
    print()
    return 0
