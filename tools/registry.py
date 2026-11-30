"""Frugal Security Tool Registry (V1 — First Wave Native Tools + Docker Extensibility).

Central catalog of Frugal's defensive security tools. Each tool entry defines:
  - id, name, category, runtime (`native` | `docker` | `lab`)
  - target_types (`codebase`, `url`, `logs`)
  - reference_script (pristine tool; live upgrades live in sibling `live.py` per ADR-008)
  - probe_target_tools (which `target_tool` entries in `prober/probes/` audit this tool)

Keeping this registry declarative makes it trivial to plug in Docker-backed
tools (Trivy, Gitleaks, Semgrep, Nuclei) alongside native tools.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class SecurityTool:
    id: str
    name: str
    category: str
    runtime: str
    description: str
    reference_script: str
    target_types: tuple[str, ...]
    probe_target_tools: tuple[str, ...]

    def resolve_executable(self, root: Path = ROOT) -> tuple[Path, str]:
        ref = (root / self.reference_script).resolve()
        live = ref.with_name("live.py")
        if live.exists():
            return live, "live"
        return ref, "reference"


FIRST_WAVE_TOOLS: tuple[SecurityTool, ...] = (
    SecurityTool(
        id="auth-log-analyzer",
        name="Auth Log Analyzer",
        category="Host / App Logs",
        runtime="native",
        description="Detects SSH & HBEC OTel JSONL brute-force, spray, and refresh-token reuse",
        reference_script="lab/tools/hbec-auth-detector/detect.py",
        target_types=("logs", "self-audit"),
        probe_target_tools=(
            "lab/tools/baseline-ssh-detector/detect.py",
            "lab/tools/hbec-auth-detector/detect.py",
        ),
    ),
    SecurityTool(
        id="secret-scanner",
        name="Secret & Key Scanner",
        category="Repo / Config",
        runtime="native",
        description="Scans codebases and configs for leaked API keys, tokens, and secrets",
        reference_script="tools/secret-scanner/scan.py",
        target_types=("codebase", "self-audit"),
        probe_target_tools=("tools/secret-scanner/scan.py",),
    ),
    SecurityTool(
        id="sast-rules",
        name="SAST Rule Engine",
        category="Codebase AST",
        runtime="native",
        description="Audits Python source files for dangerous sinks (eval/exec, shell=True, deserialization)",
        reference_script="tools/sast-rules/scan.py",
        target_types=("codebase", "self-audit"),
        probe_target_tools=("tools/sast-rules/scan.py",),
    ),
    SecurityTool(
        id="web-headers-tls",
        name="Web Headers & TLS",
        category="HTTP / Network",
        runtime="native",
        description="Checks HTTP security headers (HSTS, nosniff, CORS) on live URLs or fixtures",
        reference_script="tools/web-headers-tls/scan.py",
        target_types=("url", "self-audit"),
        probe_target_tools=("tools/web-headers-tls/scan.py",),
    ),
)


def list_tools() -> list[SecurityTool]:
    return list(FIRST_WAVE_TOOLS)


def get_tool(tool_id: str) -> SecurityTool | None:
    for tool in FIRST_WAVE_TOOLS:
        if tool.id == tool_id:
            return tool
    return None
