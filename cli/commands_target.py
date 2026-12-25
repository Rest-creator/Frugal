"""`frugal target` subcommands (show, set, verify) for fail-closed scope policy."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import config
import frugal_tui as tui
import scope

from .common import section_header


def _split_csv_args(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for raw in values or []:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
    return out


def _dedupe_merge(existing: list[str], added: list[str]) -> list[str]:
    out = list(existing)
    for item in added:
        if item not in out:
            out.append(item)
    return out


def cmd_target_show(args: argparse.Namespace) -> int:
    scope_path = Path(args.scope_file) if args.scope_file else config.SCOPE_FILE
    policy = scope.load_scope(scope_path)
    if args.json:
        print(json.dumps(policy or {"configured": False, "scope_file": str(scope_path)}, indent=2))
        return 0

    section_header(f"Target Scope Policy  ·  {scope_path.name}")
    if policy is None:
        print(f"  {tui.badge('BLOCKED')} No `scope.json` configured (fail-closed).")
        print(f"  {tui.style('Configure with:', tui.DIM)} frugal target set --allow-host victim --allow-cidr 10.211.55.0/24")
        print()
        return 0

    print(f"  Allowlisted hosts : {', '.join(policy.get('allowlisted_hosts', [])) or '(none)'}")
    print(f"  Allowlisted CIDRs : {', '.join(policy.get('allowlisted_cidrs', [])) or '(none)'}")
    print(f"  Allowlisted URLs  : {', '.join(policy.get('allowlisted_urls', [])) or '(none)'}")
    print(f"  Allowlisted paths : {', '.join(policy.get('allowlisted_paths', [])) or '(none)'}")
    print(f"  Allowlisted repos : {', '.join(policy.get('allowlisted_repos', [])) or '(none)'}")
    print(f"  Blocked CIDRs     : {', '.join(policy.get('blocked_cidrs', []))}")
    print(
        f"  Rate limits       : max_rps={policy.get('max_rps')}  "
        f"max_concurrency={policy.get('max_concurrency')}  "
        f"max_duration_s={policy.get('max_duration_s')}"
    )
    print(f"  Updated at        : {policy.get('updated_at', '-')}")
    print()
    return 0


def cmd_target_set(args: argparse.Namespace) -> int:
    scope_path = Path(args.scope_file) if args.scope_file else config.SCOPE_FILE
    if args.clear:
        policy = scope.default_policy()
    else:
        policy = scope.load_scope(scope_path) or scope.default_policy()

    allow_hosts = _split_csv_args(args.allow_host)
    allow_cidrs = _split_csv_args(args.allow_cidr)
    allow_urls = _split_csv_args(args.allow_url)
    allow_paths = _split_csv_args(getattr(args, "allow_path", None))
    allow_repos = _split_csv_args(getattr(args, "allow_repo", None))

    add_hosts = _split_csv_args(args.add_host)
    add_cidrs = _split_csv_args(args.add_cidr)
    add_urls = _split_csv_args(args.add_url)
    add_paths = _split_csv_args(getattr(args, "add_path", None))
    add_repos = _split_csv_args(getattr(args, "add_repo", None))

    if args.allow_path is not None and not allow_paths and args.allow_path == [""]:
        policy["allowlisted_paths"] = []
    elif allow_paths:
        policy["allowlisted_paths"] = allow_paths
    if allow_repos:
        policy["allowlisted_repos"] = allow_repos
    if allow_hosts:
        policy["allowlisted_hosts"] = allow_hosts
    if allow_cidrs:
        policy["allowlisted_cidrs"] = allow_cidrs
    if allow_urls:
        policy["allowlisted_urls"] = allow_urls

    if add_hosts:
        policy["allowlisted_hosts"] = _dedupe_merge(policy.get("allowlisted_hosts", []), add_hosts)
    if add_cidrs:
        policy["allowlisted_cidrs"] = _dedupe_merge(policy.get("allowlisted_cidrs", []), add_cidrs)
    if add_urls:
        policy["allowlisted_urls"] = _dedupe_merge(policy.get("allowlisted_urls", []), add_urls)
    if add_paths:
        policy["allowlisted_paths"] = _dedupe_merge(policy.get("allowlisted_paths", []), add_paths)
    if add_repos:
        policy["allowlisted_repos"] = _dedupe_merge(policy.get("allowlisted_repos", []), add_repos)

    if args.max_rps is not None:
        policy["max_rps"] = args.max_rps
    if args.max_concurrency is not None:
        policy["max_concurrency"] = args.max_concurrency
    if args.max_duration is not None:
        policy["max_duration_s"] = args.max_duration

    try:
        saved = scope.save_scope(policy, scope_path=scope_path)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "json", False):
        return cmd_target_show(argparse.Namespace(scope_file=str(saved), json=True))

    print(f"Scope updated: {saved}")
    return cmd_target_show(argparse.Namespace(scope_file=str(saved), json=False))


def cmd_target_verify(args: argparse.Namespace) -> int:
    scope_path = Path(args.scope_file) if args.scope_file else config.SCOPE_FILE
    allowed, reason = scope.validate_target(args.target, scope_path=scope_path)
    if args.json:
        print(json.dumps({"target": args.target, "allowed": allowed, "reason": reason}, indent=2))
        return 0 if allowed else 1

    status_label = "ALLOWED" if allowed else "BLOCKED"
    print(f"{status_label}: {args.target} — {reason}")
    return 0 if allowed else 1
