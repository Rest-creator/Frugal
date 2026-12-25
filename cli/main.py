"""Frugal — Unified Operator CLI entrypoint (`cli.main`).

Primary high-signal workflow:
  frugal scan <target_url>          Scan, verify true positives, write security_report.md
  frugal verify <incident_id>       Re-test one incident and transition OPEN -> MITIGATED
  frugal verify --all               Re-test all open incidents and print FIXED / STILL OPEN diff
  frugal report <target_url>        Print path to latest security_report.md (or --json)
  frugal tui                        Launch the live real-time Textual cockpit
  frugal igm status | eval          Explicit IGM self-improvement pipeline commands
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import frugal_tui as tui

from .commands_arsenal import cmd_arsenal_list, cmd_arsenal_show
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
from .commands_doctor import cmd_doctor
from .commands_incidents import cmd_incidents
from .commands_probe import (
    cmd_igm_eval,
    cmd_igm_status,
    cmd_probe_once,
    cmd_probe_start,
    cmd_probe_status,
    cmd_upgrades,
)
from .commands_scan import cmd_scan
from .commands_target import cmd_target_set, cmd_target_show, cmd_target_verify
from .commands_verify import cmd_verify
from .common import coverage_badge_text, load_report_data


def cmd_tui(args: argparse.Namespace) -> int:
    """Launch the interactive real-time TUI explicitly (`frugal tui`)."""
    from .tui import run_tui

    return run_tui(use_curses=bool(getattr(args, "curses", False)))


def _print_cli_quickstart() -> int:
    core_rows = [
        ("frugal scan <target_url>", "Scan, verify true positives & write security_report.md"),
        ("frugal verify <INC-id>", "Re-verify a single finding after patching"),
        ("frugal verify --all", "Re-verify all open incidents (FIXED / STILL OPEN diff)"),
        ("frugal report <target_url>", "Print latest security_report.md path (--json supported)"),
    ]
    ops_rows = [
        ("frugal tui", "Launch live Textual cockpit"),
        ("frugal target show | set", "Manage authorized fail-closed target scope"),
        ("frugal igm status | eval", "Inspect or run IGM self-improvement pipeline"),
        ("frugal doctor", "Check environment, Docker images & local AI CLIs"),
    ]
    print()
    print(f"  {tui.style('Frugal', f'1;{tui.EMERALD}')}  —  High-signal security scan · verify · report")
    print()
    print(f"  {tui.style('Core workflow:', tui.WHITE_BOLD)}")
    for cmd, desc in core_rows:
        print(f"    {tui.style(f'{cmd:<28}', tui.EMERALD)}  {desc}")
    print()
    print(f"  {tui.style('Interactive & operations:', tui.WHITE_BOLD)}")
    for cmd, desc in ops_rows:
        print(f"    {tui.style(f'{cmd:<28}', tui.WHITE)}  {desc}")
    print()
    return 0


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
        return cmd_scan(argparse.Namespace(target_url=None, target_path=None, tools=None, provider="auto", no_auto_igm=True, no_emit=False, json=False, all=False, scope_file=None, ledger=None, report_dir=None))
    if choice == "providers":
        return cmd_providers(argparse.Namespace())
    if choice == "matrix":
        return cmd_matrix(argparse.Namespace(live_lab=False, json=False))
    if choice == "report":
        return cmd_report(argparse.Namespace(target_url=None, json=False, no_write=False, security=False, domain=None, report_dir=None, snapshot=False))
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
        description="Frugal — Action-First Security Scanner: scan -> verify -> report -> re-verify.",
    )
    parser.add_argument("--repl", action="store_true", help="Launch line-oriented interactive REPL.")
    parser.add_argument("--tui", action="store_true", help="Launch real-time Textual TUI (alias for `frugal tui`).")
    parser.add_argument("--curses", action="store_true", help="Use legacy stdlib curses TUI instead of Textual.")
    parser.add_argument("--report-dir", default=None, help="Override base directory for domain security reports (default: ./reports).")
    parser.add_argument("--no-auto-report", action="store_true", help="Disable automatic security_report.md updates on findings/passes.")
    parser.add_argument("--report-update-mode", choices=("on_finding", "on_pass"), default=None, help="When to auto-update domain security_report.md.")
    sub = parser.add_subparsers(dest="command")

    # ── Primary Action-First Workflow ───────────────────────────────────────
    p_scan = sub.add_parser("scan", help="Scan a target URL (verified true positives + security_report.md) or local repo.")
    p_scan.add_argument("target_url", nargs="?", default=None, help="Target URL or domain (e.g. https://example.com).")
    p_scan.add_argument("--target", dest="target_path", default=None, help="Alternative flag for target URL, directory, or file.")
    p_scan.add_argument("--all", action="store_true", help="Include suppressed soft-404 / signature-mismatch false positives in output.")
    p_scan.add_argument("--tools", default=None, help="Legacy mode: comma-separated tool IDs (or 'all').")
    p_scan.add_argument("--provider", default="auto", help="LLM provider for legacy self-audit mode.")
    p_scan.add_argument("--auto-igm", action="store_true", help="Opt-in inline IGM+IEM during legacy self-audit scan.")
    p_scan.add_argument("--no-auto-igm", action="store_true", help="Skip inline IGM+IEM (default).")
    p_scan.add_argument("--no-emit", action="store_true", help="Do not write FINDING-*.md files in legacy mode.")
    p_scan.add_argument("--scope-file", default=None, help="Override path to scope.json.")
    p_scan.add_argument("--ledger", default=None, help="Override path to incidents.jsonl.")
    p_scan.add_argument("--report-dir", default=None, help="Override base directory for security_report.md.")
    p_scan.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_scan.set_defaults(func=cmd_scan)

    p_ver = sub.add_parser("verify", help="Re-verify one incident ID or all open incidents after patching.")
    p_ver.add_argument("incident_id", nargs="?", default=None, help="Incident ID (e.g. INC-a1b2c3d4e5f6) to re-test.")
    p_ver.add_argument("--all", action="store_true", help="Re-check all currently OPEN incidents and print FIXED / STILL OPEN diff.")
    p_ver.add_argument("--include-mitigated", action="store_true", help="With --all, also re-check MITIGATED incidents for regressions.")
    p_ver.add_argument("--target", default=None, help="Filter --all verification to one target URL.")
    p_ver.add_argument("--scope-file", default=None, help="Override path to scope.json.")
    p_ver.add_argument("--ledger", default=None, help="Override path to incidents.jsonl.")
    p_ver.add_argument("--report-dir", default=None, help="Override base directory for security_report.md.")
    p_ver.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ver.set_defaults(func=cmd_verify)

    p_rep = sub.add_parser("report", help="Print path to latest security_report.md (or generate loophole summary).")
    p_rep.add_argument("target_url", nargs="?", default=None, help="Target URL or domain (prints path to security_report.md).")
    p_rep.add_argument("--json", action="store_true", help="Output structured JSON (for scripting / coding agents).")
    p_rep.add_argument("--no-write", action="store_true", help="Skip writing legacy loophole_summary.*.")
    p_rep.add_argument("--security", action="store_true", help="Generate/export the agent-ready domain security_report.md.")
    p_rep.add_argument("--domain", default=None, help="Target domain/URL for security_report.md.")
    p_rep.add_argument("--report-dir", default=None, help="Override base report directory.")
    p_rep.add_argument("--ledger", default=None, help="Override path to incidents.jsonl.")
    p_rep.add_argument("--scope-file", default=None, help="Override path to scope.json.")
    p_rep.add_argument("--snapshot", action="store_true", help="Also write a timestamped snapshot copy.")
    p_rep.set_defaults(func=cmd_report)

    p_tui = sub.add_parser("tui", help="Launch Frugal's live real-time Textual cockpit.")
    p_tui.add_argument("--curses", action="store_true", help="Use legacy stdlib curses TUI instead of Textual.")
    p_tui.set_defaults(func=cmd_tui)

    # ── Explicit IGM Self-Improvement Commands (muted from default scan/verify) ──
    p_igm = sub.add_parser("igm", help="Inspect or run the IGM self-improvement pipeline explicitly.")
    igm_sub = p_igm.add_subparsers(dest="igm_action", required=True)

    p_igm_st = igm_sub.add_parser("status", help="Show pending UPGRADE_REQUEST items.")
    p_igm_st.add_argument("--candidates-dir", default=None, help="Override candidates/ directory.")
    p_igm_st.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_igm_st.set_defaults(func=cmd_igm_status)

    p_igm_ev = igm_sub.add_parser("eval", help="Generate & evaluate an IGM upgrade request through the 4-gate IEM harness.")
    p_igm_ev.add_argument("request_id", nargs="?", default=None, help="UPGRADE_REQUEST-<id> (defaults to oldest open request).")
    p_igm_ev.add_argument("--deterministic", action="store_true", help="Use offline deterministic IGM generator.")
    p_igm_ev.add_argument("--provider", default="auto", help="LLM provider: auto|claude|codex|agy|anthropic_api.")
    p_igm_ev.add_argument("--candidates-dir", default=None, help="Override candidates/ directory.")
    p_igm_ev.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_igm_ev.set_defaults(func=cmd_igm_eval)

    # ── Scope, Ledger, Diagnostics & Advanced Commands ──────────────────────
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
    p_tgt_set.add_argument("--allow-path", action="append", default=None, help="Replace allowlisted local codebase path(s).")
    p_tgt_set.add_argument("--allow-repo", action="append", default=None, help="Replace allowlisted GitHub repo(s) (owner/name).")
    p_tgt_set.add_argument("--add-host", action="append", default=None, help="Append host(s) to allowlist.")
    p_tgt_set.add_argument("--add-cidr", action="append", default=None, help="Append CIDR(s) to allowlist.")
    p_tgt_set.add_argument("--add-url", action="append", default=None, help="Append URL(s) to allowlist.")
    p_tgt_set.add_argument("--add-path", action="append", default=None, help="Append local codebase path(s) to allowlist.")
    p_tgt_set.add_argument("--add-repo", action="append", default=None, help="Append GitHub repo(s) (owner/name) to allowlist.")
    p_tgt_set.add_argument("--max-rps", type=float, default=None, help="Max requests per second.")
    p_tgt_set.add_argument("--max-concurrency", type=int, default=None, help="Max concurrent probes.")
    p_tgt_set.add_argument("--max-duration", type=int, default=None, help="Max probe duration in seconds.")
    p_tgt_set.add_argument("--clear", action="store_true", help="Reset allowlists to empty before applying flags.")
    p_tgt_set.add_argument("--scope-file", default=None, help="Override path to scope.json.")
    p_tgt_set.add_argument("--json", action="store_true", help="Output raw JSON.")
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

    p_upg = sub.add_parser("upgrades", help="Alias for `frugal igm` — inspect/evaluate pending UPGRADE_REQUEST items.")
    p_upg.add_argument("--eval", dest="eval_request", default=None, help="UPGRADE_REQUEST-<id> to generate & evaluate.")
    p_upg.add_argument("--deterministic", action="store_true", help="Use offline deterministic IGM generator.")
    p_upg.add_argument("--provider", default="auto", help="LLM provider: auto|claude|codex|agy|anthropic_api.")
    p_upg.add_argument("--candidates-dir", default=None, help="Override candidates/ directory.")
    p_upg.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_upg.set_defaults(func=cmd_upgrades)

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
