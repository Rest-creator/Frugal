"""Centralized paths and defaults for Frugal V1.

Single source of truth for repository paths so actors (prober, IGM, IEM,
deploy_actor, orchestrator, reporter, sandbox, CLI) never duplicate path
constants or drift out of sync.
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Core actor directories
CANDIDATES_DIR = ROOT / "candidates"
VERDICTS_DIR = ROOT / "iem" / "verdicts"
APPROVALS_DIR = ROOT / "deploy_actor" / "approvals"
BACKUPS_DIR = ROOT / "deploy_actor" / "backups"
DEPLOY_LEDGER_FILE = ROOT / "deploy_actor" / "version_ledger.jsonl"

# Benchmark stores (protected is SHA-256 sealed per ADR-002)
PROTECTED_BENCHMARKS_DIR = ROOT / "benchmarks" / "protected"
PROTECTED_MANIFEST_FILE = PROTECTED_BENCHMARKS_DIR / "manifest.json"
ADAPTIVE_BENCHMARKS_DIR = ROOT / "benchmarks" / "adaptive"

# Prober & orchestrator runtime state
PROBER_DIR = ROOT / "prober"
PROBER_PROBES_DIR = PROBER_DIR / "probes"
PROBER_RESULTS_DIR = PROBER_DIR / "results"
ORCHESTRATOR_STATE_FILE = ROOT / "orchestrator" / "state.json"
PROBE_STATE_FILE = ROOT / "orchestrator" / "probe_state.json"

# Reports & incident ledger
REPORTS_DIR = ROOT / "reports"
INCIDENTS_LEDGER_FILE = REPORTS_DIR / "incidents.jsonl"
INCIDENTS_MD_FILE = REPORTS_DIR / "incidents.md"

# Continuous domain-scoped agent-ready Markdown reports
REPORT_DIR = Path(os.environ.get("FRUGAL_REPORT_DIR", str(REPORTS_DIR)))
REPORT_AUTO_WRITE = os.environ.get("FRUGAL_REPORT_AUTO_WRITE", "1").strip().lower() not in (
    "0",
    "false",
    "no",
    "off",
)
REPORT_UPDATE_MODE = (
    os.environ.get("FRUGAL_REPORT_UPDATE_MODE", "on_finding").strip().lower()
    if os.environ.get("FRUGAL_REPORT_UPDATE_MODE", "on_finding").strip().lower() in ("on_finding", "on_pass")
    else "on_finding"
)

# Active probing arsenal (default tracked, live gitignored per ADR-008)
ARSENAL_DEFAULT_DIR = ROOT / "arsenal" / "default"
ARSENAL_LIVE_DIR = ROOT / "arsenal" / "live"

# Target scope policy (gitignored runtime file + tracked template)
SCOPE_FILE = ROOT / "scope.json"
SCOPE_EXAMPLE_FILE = ROOT / "scope.example.json"

# Legacy Sprint-1 fallback reference detector
DEFAULT_BASELINE_TOOL = ROOT / "lab" / "tools" / "baseline-ssh-detector" / "detect.py"

# Default sandbox resource bounds
DEFAULT_SANDBOX_CPUS = "1.0"
DEFAULT_SANDBOX_MEMORY = "512m"
DEFAULT_SANDBOX_PIDS_LIMIT = 256
DEFAULT_SANDBOX_TMPFS_SPEC = "/tmp:rw,noexec,nosuid,size=64m"
DEFAULT_SANDBOX_PYTHON_IMAGES = (
    "python:3.12-slim",
    "python:3.13-slim",
    "python:3.11-slim",
    "frugal-lab-victim:latest",
)
