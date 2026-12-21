"""Frugal — Unified Operator CLI entrypoint (`cli.main`)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import frugal_tui as tui

from .commands_core import (
    cmd_approve,
    cmd_cycle,
    cmd_deploy,
    cmd_fix,
    cmd_matrix,
    cmd_promote_test,
    cmd_providers,
    cmd_report,
    cmd_rollback,
    cmd_status,
)
from .commands_arsenal import cmd_arsenal_list, cmd_arsenal_show
from .commands_doctor import cmd_doctor
from .commands_incidents import cmd_incidents
from .commands_probe import cmd_probe_once, cmd_probe_start, cmd_probe_status, cmd_upgrades
from .commands_scan import cmd_scan
from .commands_target import cmd_target_set, cmd_target_show, cmd_target_verify
from .common import coverage_badge_text, load_report_data


def cmd_home(parser: argparse.ArgumentParser) -> int:
    report = load_report_data()
    coverage_line = coverage_badge_text(report)

    menu_items = [
        ("status", "frugal status", "view coverage & open loopholes"),
        ("target", "frugal target", "view authorized target scope policy"),
        ("incidents", "frugal incidents", "view deduplicated incident ledger"),
        ("scan", "frugal scan", "actively probe defenses for gaps"),
        ("fix", "frugal fix", "generate & evaluate fix via CLI agent"),
        ("approve", "frugal approve", "human-approve a verified fix"),
        ("deploy", "frugal deploy", "deploy approved fix & re-probe"),
        ("providers", "frugal providers", "check claude / codex / agy"),
        ("matrix", "frugal matrix", "cross-layer Host vs Suricata vs Wazuh"),
        ("report", "frugal report", "full coverage & findings matrix"),
        ("help", "view all commands", ""),
    ]

    choice = tui.interactive_home(menu_items, coverage_line=coverage_line)
    if choice is None:
        return 0
    if choice == "help":
        parser.print_help()
        return 0
    if choice == "status":
        return cmd_status(argparse.Namespace())
    if choice == "target":
        return cmd_target_show(argparse.Namespace(scope_file=None, json=False))
    if choice == "incidents":
        return cmd_incidents(argparse.Namespace(status=None, severity=None, target=None, json=False, export_md=False, ledger=None, md_out=None))
    if choice == "scan":
        return cmd_scan(argparse.Namespace(target_path=None, tools=None, provider="auto", no_auto_igm=False, no_emit=False, json=False))
    if choice == "providers":
        return cmd_providers(argparse.Namespace())
    if choice == "matrix":
        return cmd_matrix(argparse.Namespace(live_lab=False, json=False))
    if choice == "report":
        return cmd_report(argparse.Namespace(json=False, no_write=False))
    if choice == "fix":
        return cmd_fix(argparse.Namespace(finding_id=None, generator="llm", provider="auto", model=None, max_attempts=3))
    if choice == "approve":
        return cmd_approve(argparse.Namespace(verdict_id=None, by=None, notes=""))
    if choice == "deploy":
        return cmd_deploy(argparse.Namespace(verdict_id=None, no_reprobe=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frugal",
        description="Frugal — Active Loophole Discovery & Self-Learning Defensive CLI.",
    )
    parser.add_argument("--repl", action="store_true", help="Launch line-oriented interactive REPL instead of TUI.")
    parser.add_argument("--tui", action="store_true", help="Launch real-time Textual TUI (default in interactive terminals).")
    parser.add_argument("--curses", action="store_true", help="Use legacy stdlib curses TUI instead of Textual.")
    parser.add_argument("--report-dir", default=None, help="Override base directory for domain security reports (default: ./reports).")
    parser.add_argument("--no-auto-report", action="store_true", help="Disable automatic security_report.md updates on findings/passes.")
    parser.add_argument("--report-update-mode", choices=("on_finding", "on_pass"), default=None, help="When to auto-update domain security_report.md.")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("status", help="Show coverage, open loopholes, pending approvals, and ready providers.").set_defaults(func=cmd_status)
    p_doc = sub.add_parser("doctor", help="Verify Docker sandbox, /sandbox/out permissions, UPG-SAFETY-001 hashes, and scanners.")
    p_doc.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_doc.add_argument("--init", action="store_true", help="Initialize ~/.config/frugal and ~/.local/share/frugal defaults.")
    p_doc.set_defaults(func=cmd_doctor)
    sub.add_parser("providers", help="Check readiness of subscribed CLI agents (claude, codex, agy, anthropic_api).").set_defaults(func=cmd_providers)

    p_mat = sub.add_parser("matrix", help="Show Cross-Layer Defense Matrix (Host Detector vs Suricata NIDS vs Wazuh HIDS).")
    p_mat.add_argument("--live-lab", action="store_true", help="Query live Docker Suricata/Wazuh telemetry.")
    p_mat.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_mat.set_defaults(func=cmd_matrix)

    p_tgt = sub.add_parser("target", help="Manage the fail-closed target scope allowlist & rate limits.")
    tgt_sub = p_tgt.add_subparsers(dest="target_action", required=True)

    p_tgt_show = tgt_sub.add_parser("show", help="Display current scope.json policy.")
    p_tgt_show.add_argument("--scope-file", default=None, help="Override path to scope.json.")
    p_tgt_show.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_tgt_show.set_defaults(func=cmd_target_show)

    p_tgt_set = tgt_sub.add_parser("set", help="Set or update scope.json allowlists and rate limits.")
    p_tgt_set.add_argument("--allow-host", action="append", default=None, help="Replace allowlisted host(s) (repeatable or CSV).")
    p_tgt_set.add_argument("--allow-cidr", action="append", default=None, help="Replace allowlisted CIDR(s) (repeatable or CSV).")
    p_tgt_set.add_argument("--allow-url", action="append", default=None, help="Replace allowlisted URL(s) (repeatable or CSV).")
    p_tgt_set.add_argument("--add-host", action="append", default=None, help="Append host(s) to allowlist.")
    p_tgt_set.add_argument("--add-cidr", action="append", default=None, help="Append CIDR(s) to allowlist.")
    p_tgt_set.add_argument("--add-url", action="append", default=None, help="Append URL(s) to allowlist.")
    p_tgt_set.add_argument("--max-rps", type=float, default=None, help="Max requests per second.")
    p_tgt_set.add_argument("--max-concurrency", type=int, default=None, help="Max concurrent probes.")
    p_tgt_set.add_argument("--max-duration", type=int, default=None, help="Max probe duration in seconds.")
    p_tgt_set.add_argument("--clear", action="store_true", help="Reset allowlists to empty before applying flags.")
    p_tgt_set.add_argument("--scope-file", default=None, help="Override path to scope.json.")
    p_tgt_set.set_defaults(func=cmd_target_set)

    p_tgt_ver = tgt_sub.add_parser("verify", help="Check whether a host, IP, or URL is allowed by scope.json.")
    p_tgt_ver.add_argument("target", help="Host, IP, or URL to verify.")
    p_tgt_ver.add_argument("--scope-file", default=None, help="Override path to scope.json.")
    p_tgt_ver.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_tgt_ver.set_defaults(func=cmd_target_verify)

    p_inc = sub.add_parser("incidents", help="View and export the deduplicated timestamped incident ledger.")
    p_inc.add_argument("--status", choices=("open", "mitigated", "accepted_risk"), default=None)
    p_inc.add_argument("--severity", choices=("critical", "high", "medium", "low", "info"), default=None)
    p_inc.add_argument("--target", default=None, help="Filter by exact target.")
    p_inc.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_inc.add_argument("--export-md", action="store_true", help="Write/update reports/incidents.md.")
    p_inc.add_argument("--ledger", default=None, help="Override path to incidents.jsonl.")
    p_inc.add_argument("--md-out", default=None, help="Override output path for incidents.md.")
    p_inc.set_defaults(func=cmd_incidents)

    p_probe = sub.add_parser("probe", help="Run continuous or single-pass adversarial probing against a target.")
    probe_sub = p_probe.add_subparsers(dest="probe_action", required=True)

    p_p_once = probe_sub.add_parser("once", help="Run one rotating sandboxed probing pass.")
    p_p_once.add_argument("--target", default=None, help="Authorized target URL/host/path (defaults to scope.json).")
    p_p_once.add_argument("--item", default=None, help="Specific arsenal item ID to run.")
    p_p_once.add_argument("--reset-breaker", action="store_true", help="Reset a tripped circuit breaker before running the pass.")
    p_p_once.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_p_once.add_argument("--state-file", default=None, help="Override probe_state.json path.")
    p_p_once.add_argument("--scope-file", default=None, help="Override scope.json path.")
    p_p_once.add_argument("--ledger", default=None, help="Override incidents.jsonl path.")
    p_p_once.set_defaults(func=cmd_probe_once)

    p_p_start = probe_sub.add_parser("start", help="Run the continuous angle-shifting probing loop.")
    p_p_start.add_argument("--target", default=None, help="Authorized target URL/host/path.")
    p_p_start.add_argument("--interval", type=int, default=30, help="Seconds between passes (default: 30).")
    p_p_start.add_argument("--max-passes", type=int, default=None, help="Stop after N passes.")
    p_p_start.add_argument("--state-file", default=None, help="Override probe_state.json path.")
    p_p_start.add_argument("--scope-file", default=None, help="Override scope.json path.")
    p_p_start.set_defaults(func=cmd_probe_start)

    p_p_status = probe_sub.add_parser("status", help="Show probe loop state, circuit breaker, and open upgrade requests.")
    p_p_status.add_argument("--reset-breaker", action="store_true", help="Reset a tripped circuit breaker.")
    p_p_status.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_p_status.add_argument("--state-file", default=None, help="Override probe_state.json path.")
    p_p_status.add_argument("--candidates-dir", default=None, help="Override candidates/ directory.")
    p_p_status.set_defaults(func=cmd_probe_status)

    p_ars = sub.add_parser("arsenal", help="List and inspect active probing tools, profiles, and chains.")
    ars_sub = p_ars.add_subparsers(dest="arsenal_action", required=True)

    p_a_list = ars_sub.add_parser("list", help="List active arsenal items.")
    p_a_list.add_argument("--kind", choices=("profile", "probe", "chain"), default=None)
    p_a_list.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_a_list.set_defaults(func=cmd_arsenal_list)

    p_a_show = ars_sub.add_parser("show", help="Show full details of one arsenal item.")
    p_a_show.add_argument("item_id", help="Arsenal item ID.")
    p_a_show.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_a_show.set_defaults(func=cmd_arsenal_show)

    p_upg = sub.add_parser("upgrades", help="Inspect pending UPGRADE_REQUEST items and run IGM + 4-gate IEM evaluation.")
    p_upg.add_argument("--eval", dest="eval_request", default=None, help="UPGRADE_REQUEST-<id> to generate & evaluate.")
    p_upg.add_argument("--deterministic", action="store_true", help="Use offline deterministic IGM generator.")
    p_upg.add_argument("--provider", default="auto", help="LLM provider: auto|claude|codex|agy|anthropic_api.")
    p_upg.add_argument("--candidates-dir", default=None, help="Override candidates/ directory.")
    p_upg.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_upg.set_defaults(func=cmd_upgrades)

    p_scan = sub.add_parser("scan", help="Interactive tool-by-tool security scan with self-audit & auto-IGM.")
    p_scan.add_argument("--target", dest="target_path", default=None, help="Target directory, file, or URL to scan.")
    p_scan.add_argument("--tools", default=None, help="Comma-separated tool IDs (or 'all').")
    p_scan.add_argument("--provider", default="auto", help="LLM provider: auto|claude|codex|agy|anthropic_api.")
    p_scan.add_argument("--no-auto-igm", action="store_true", help="Skip automatic inline IGM+IEM.")
    p_scan.add_argument("--no-emit", action="store_true", help="Do not write FINDING-*.md files.")
    p_scan.add_argument("--json", action="store_true", help="Output raw JSON summary.")
    p_scan.set_defaults(func=cmd_scan)

    p_rep = sub.add_parser("report", help="Print and save loophole & agent-ready domain security reports.")
    p_rep.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_rep.add_argument("--no-write", action="store_true", help="Skip writing reports/loophole_summary.*.")
    p_rep.add_argument("--security", action="store_true", help="Generate/export the agent-ready domain security_report.md.")
    p_rep.add_argument("--domain", default=None, help="Target domain/URL for security_report.md.")
    p_rep.add_argument("--report-dir", default=None, help="Override base report directory.")
    p_rep.add_argument("--snapshot", action="store_true", help="Also write a timestamped snapshot copy.")
    p_rep.set_defaults(func=cmd_report)

    p_fix = sub.add_parser("fix", help="Generate and evaluate a fix for one finding.")
    p_fix.add_argument("finding_id", nargs="?", default=None)
    p_fix.add_argument("--generator", choices=("llm", "deterministic"), default="llm")
    p_fix.add_argument("--provider", default="auto")
    p_fix.add_argument("--model", default=None)
    p_fix.add_argument("--max-attempts", type=int, default=3)
    p_fix.set_defaults(func=cmd_fix)

    p_cyc = sub.add_parser("cycle", help="Run one orchestrator pass across all findings.")
    p_cyc.add_argument("--probe", action="store_true")
    p_cyc.add_argument("--generator", choices=("llm", "deterministic"), default=None)
    p_cyc.add_argument("--provider", default=None)
    p_cyc.add_argument("--max-attempts", type=int, default=3)
    p_cyc.set_defaults(func=cmd_cycle)

    p_app = sub.add_parser("approve", help="Record human approval for an IEM-approved verdict.")
    p_app.add_argument("verdict_id", nargs="?", default=None)
    p_app.add_argument("--by", default=None)
    p_app.add_argument("--notes", default="")
    p_app.set_defaults(func=cmd_approve)

    p_dep = sub.add_parser("deploy", help="Deploy an approved verdict to live.py and re-probe.")
    p_dep.add_argument("verdict_id", nargs="?", default=None)
    p_dep.add_argument("--no-reprobe", action="store_true")
    p_dep.set_defaults(func=cmd_deploy)

    p_rb = sub.add_parser("rollback", help="Roll back a deployment from version_ledger.jsonl.")
    p_rb.add_argument("deploy_id")
    p_rb.add_argument("--no-reprobe", action="store_true")
    p_rb.set_defaults(func=cmd_rollback)

    p_pt = sub.add_parser("promote-test", help="Promote a human-reviewed probe or proposal into benchmarks/adaptive/.")
    p_pt.add_argument("source", type=Path)
    p_pt.add_argument("--by", required=True)
    p_pt.add_argument("--notes", default="")
    p_pt.set_defaults(func=cmd_promote_test)

    return parser


def main(argv: list[str] | None = None) -> int:
    import config  # noqa: E402

    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "report_dir", None):
        config.REPORT_DIR = Path(args.report_dir)
    if getattr(args, "no_auto_report", False):
        config.REPORT_AUTO_WRITE = False
    if getattr(args, "report_update_mode", None):
        config.REPORT_UPDATE_MODE = args.report_update_mode

    if not args.command:
        if getattr(args, "repl", False):
            from .repl import run_session

            return run_session()
        from .tui import run_tui

        return run_tui(use_curses=bool(getattr(args, "curses", False)))
    return int(args.func(args))


def app() -> None:
    """Console script entry point (`frugal = cli.main:app`)."""
    raise SystemExit(main())
