"""Centralized paths and defaults for Frugal V1.

Single source of truth for repository & XDG runtime paths so actors (prober,
IGM, IEM, deploy_actor, orchestrator, reporter, sandbox, CLI) never duplicate
path constants or drift out of sync.

Supports both:
  - In-repo development checkouts (`.git/` present): uses repo-local runtime dirs
    by default so existing workflows & tests continue working unchanged.
  - Installed global tool (`uv tool install` / `pipx install` or `FRUGAL_USE_XDG=1`):
    stores config in `~/.config/frugal/` and runtime state/reports/ledger in
    `~/.local/share/frugal/` (XDG Base Directory Specification).
"""
from __future__ import annotations

import os
import shutil
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _load_dotenv_file(env_path: Path) -> None:
    """Minimal stdlib .env loader (never overwrites already-set environment variables)."""
    if not env_path.is_file():
        return
    try:
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


# XDG Base Directories
XDG_CONFIG_HOME = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
XDG_DATA_HOME = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
FRUGAL_CONFIG_DIR = Path(os.environ.get("FRUGAL_CONFIG_DIR") or (XDG_CONFIG_HOME / "frugal"))
FRUGAL_DATA_DIR = Path(os.environ.get("FRUGAL_DATA_DIR") or (XDG_DATA_HOME / "frugal"))

# Load optional local & XDG .env files (explicit env vars always win)
_load_dotenv_file(Path.cwd() / ".env")
_load_dotenv_file(FRUGAL_CONFIG_DIR / ".env")

_IS_REPO_CHECKOUT = (ROOT / ".git").exists()
USE_XDG_RUNTIME = (
    (not _IS_REPO_CHECKOUT)
    or os.environ.get("FRUGAL_USE_XDG", "").strip().lower() in ("1", "true", "yes")
    or bool(os.environ.get("FRUGAL_CONFIG_DIR") or os.environ.get("FRUGAL_DATA_DIR"))
)

# Read-only package assets (always inside installed package / repo ROOT)
PROTECTED_BENCHMARKS_DIR = ROOT / "benchmarks" / "protected"
PROTECTED_MANIFEST_FILE = PROTECTED_BENCHMARKS_DIR / "manifest.json"
ADAPTIVE_BENCHMARKS_DIR = ROOT / "benchmarks" / "adaptive"
PROBER_DIR = ROOT / "prober"
PROBER_PROBES_DIR = PROBER_DIR / "probes"
ARSENAL_DEFAULT_DIR = ROOT / "arsenal" / "default"
SCOPE_EXAMPLE_FILE = ROOT / "scope.example.json"
DEFAULT_BASELINE_TOOL = ROOT / "lab" / "tools" / "baseline-ssh-detector" / "detect.py"

# Mutable runtime directories (XDG when installed globally; repo-local in git checkout)
if USE_XDG_RUNTIME:
    SCOPE_FILE = FRUGAL_CONFIG_DIR / "scope.json"
    CANDIDATES_DIR = FRUGAL_DATA_DIR / "candidates"
    VERDICTS_DIR = FRUGAL_DATA_DIR / "verdicts"
    APPROVALS_DIR = FRUGAL_DATA_DIR / "approvals"
    BACKUPS_DIR = FRUGAL_DATA_DIR / "backups"
    DEPLOY_LEDGER_FILE = FRUGAL_DATA_DIR / "deploy_actor" / "version_ledger.jsonl"
    PROBER_RESULTS_DIR = FRUGAL_DATA_DIR / "prober_results"
    ORCHESTRATOR_STATE_FILE = FRUGAL_DATA_DIR / "orchestrator" / "state.json"
    PROBE_STATE_FILE = FRUGAL_DATA_DIR / "orchestrator" / "probe_state.json"
    REPORTS_DIR = FRUGAL_DATA_DIR / "reports"
    ARSENAL_LIVE_DIR = FRUGAL_DATA_DIR / "arsenal" / "live"
else:
    SCOPE_FILE = ROOT / "scope.json"
    CANDIDATES_DIR = ROOT / "candidates"
    VERDICTS_DIR = ROOT / "iem" / "verdicts"
    APPROVALS_DIR = ROOT / "deploy_actor" / "approvals"
    BACKUPS_DIR = ROOT / "deploy_actor" / "backups"
    DEPLOY_LEDGER_FILE = ROOT / "deploy_actor" / "version_ledger.jsonl"
    PROBER_RESULTS_DIR = PROBER_DIR / "results"
    ORCHESTRATOR_STATE_FILE = ROOT / "orchestrator" / "state.json"
    PROBE_STATE_FILE = ROOT / "orchestrator" / "probe_state.json"
    REPORTS_DIR = ROOT / "reports"
    ARSENAL_LIVE_DIR = ROOT / "arsenal" / "live"

# Reports & incident ledger
INCIDENTS_LEDGER_FILE = REPORTS_DIR / "incidents.jsonl"
INCIDENTS_MD_FILE = REPORTS_DIR / "incidents.md"

# Per-tool live telemetry for a single `probe once` pass (tool_start/tool_done/
# log lines), appended in real time so a web UI can tail it while the pass is
# still running rather than waiting for the pass to finish.
TOOL_EVENTS_FILE = REPORTS_DIR / "tool_events.jsonl"
PROBE_RUNS_FILE = REPORTS_DIR / "probe_runs.jsonl"
HYPOTHESES_FILE = REPORTS_DIR / "hypotheses.json"

# Size-based rotation limits for high-volume JSONL event logs
TOOL_EVENTS_MAX_BYTES = max(
    64 * 1024,
    int(os.environ.get("FRUGAL_TOOL_EVENTS_MAX_BYTES", str(5 * 1024 * 1024))),
)
TOOL_EVENTS_BACKUP_COUNT = max(1, int(os.environ.get("FRUGAL_TOOL_EVENTS_BACKUP_COUNT", "3")))
PROBE_RUNS_MAX_BYTES = max(
    64 * 1024,
    int(os.environ.get("FRUGAL_PROBE_RUNS_MAX_BYTES", str(2 * 1024 * 1024))),
)
PROBE_RUNS_BACKUP_COUNT = max(1, int(os.environ.get("FRUGAL_PROBE_RUNS_BACKUP_COUNT", "3")))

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


def load_toml_config() -> dict:
    """Load optional settings from `~/.config/frugal/config.toml` and `./config.toml`."""
    merged: dict = {}
    for path in (FRUGAL_CONFIG_DIR / "config.toml", ROOT / "config.toml", Path.cwd() / "config.toml"):
        if not path.is_file():
            continue
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                merged.update(data)
        except (OSError, tomllib.TOMLDecodeError):
            continue
    return merged


_TOML_CFG = load_toml_config()
_AI_SECTION = _TOML_CFG.get("ai") if isinstance(_TOML_CFG.get("ai"), dict) else {}

# Opt-in local CLI AI Interpreter settings (zero API keys)
AI_AGENT = str(
    os.environ.get("FRUGAL_AI_AGENT")
    or _TOML_CFG.get("ai_agent")
    or _AI_SECTION.get("ai_agent")
    or _AI_SECTION.get("agent")
    or "auto"
).strip().lower()

try:
    AI_TIMEOUT_S = max(
        10,
        int(
            os.environ.get("FRUGAL_AI_TIMEOUT_S")
            or _TOML_CFG.get("ai_timeout_s")
            or _AI_SECTION.get("timeout_s")
            or 45
        ),
    )
except (TypeError, ValueError):
    AI_TIMEOUT_S = 45

# Default sandbox resource bounds
DEFAULT_SANDBOX_CPUS = "1.0"
DEFAULT_SANDBOX_MEMORY = "512m"
DEFAULT_SANDBOX_PIDS_LIMIT = 256
# Nuclei splits its template corpus into this many shards; one shard runs per
# nuclei pass so a continuous hunt covers everything without raising per-pass load.
NUCLEI_SHARD_COUNT = 300
DEFAULT_SANDBOX_TMPFS_SPEC = "/tmp:rw,noexec,nosuid,size=64m"
DEFAULT_SANDBOX_PYTHON_IMAGES = (
    "python:3.12-slim",
    "python:3.13-slim",
    "python:3.11-slim",
    "frugal-lab-victim:latest",
)


def init_xdg_dirs() -> dict[str, Path]:
    """Ensure XDG config and data directories exist with default templates."""
    dirs = {
        "config_dir": FRUGAL_CONFIG_DIR,
        "data_dir": FRUGAL_DATA_DIR,
        "reports_dir": FRUGAL_DATA_DIR / "reports",
        "arsenal_live_dir": FRUGAL_DATA_DIR / "arsenal" / "live",
        "candidates_dir": FRUGAL_DATA_DIR / "candidates",
        "verdicts_dir": FRUGAL_DATA_DIR / "verdicts",
        "approvals_dir": FRUGAL_DATA_DIR / "approvals",
        "backups_dir": FRUGAL_DATA_DIR / "backups",
        "orchestrator_dir": FRUGAL_DATA_DIR / "orchestrator",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    example_dst = FRUGAL_CONFIG_DIR / "scope.example.json"
    if SCOPE_EXAMPLE_FILE.exists() and not example_dst.exists():
        try:
            shutil.copy2(SCOPE_EXAMPLE_FILE, example_dst)
        except OSError:
            pass
    return dirs
