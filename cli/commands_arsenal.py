"""`frugal arsenal` subcommands (list, show) for inspecting active probing tools."""
from __future__ import annotations

import argparse
import json
import sys

import frugal_tui as tui
from arsenal import registry as arsenal_registry

from .common import section_header


def cmd_arsenal_list(args: argparse.Namespace) -> int:
    items = arsenal_registry.list_arsenal(kind=args.kind)
    if args.json:
        print(json.dumps(items, indent=2))
        return 0

    section_header(f"Active Probing Arsenal  ·  {len(items)} item(s)")
    if not items:
        print(f"  {tui.style('No arsenal items found.', tui.DIM)}")
        print()
        return 0

    print(f"  {tui.style('ID', tui.DIM):<40}  {tui.style('KIND', tui.DIM):<16}  {tui.style('SOURCE', tui.DIM):<18}  {tui.style('TARGETS', tui.DIM):<18}  {tui.style('ANGLE', tui.DIM)}")
    for item in items:
        targets = ",".join(item.get("target_types") or [])
        src_badge = tui.badge("UPGRADED") if item.get("source") == "upgraded" else tui.style("default ", tui.DIM)
        item_id_col = f"{item['id']:<30}"
        print(
            f"  {tui.style(item_id_col, tui.WHITE)}  {item['kind']:<8}  {src_badge:<10}  "
            f"{targets:<10}  {tui.style(item.get('angle_summary', ''), tui.DIM)}"
        )
    print()
    return 0


def cmd_arsenal_show(args: argparse.Namespace) -> int:
    item = arsenal_registry.get_arsenal_item(args.item_id)
    if item is None:
        print(f"Error: arsenal item not found: {args.item_id}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(item, indent=2))
        return 0

    section_header(f"Arsenal Item  ·  {item['id']}")
    print(f"  Kind        : {item['kind']}   Version: {item['version']}   Source: {item['source']}")
    print(f"  Targets     : {', '.join(item.get('target_types') or [])}")
    print(f"  Angle       : {item.get('angle_summary', '-')}")
    print(f"  Description : {item.get('description', '-')}")
    print(f"  Live path   : {item.get('path', '-')}")
    print()
    print(json.dumps(item.get("data", {}), indent=2))
    print()
    return 0
