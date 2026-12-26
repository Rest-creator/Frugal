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

    def resolve_executable_for_target(self, target_str: str | None = None, root: Path = ROOT) -> tuple[Path, str]:
        """Resolve the best executable for a specific target path.

        For multi-format tools like `auth-log-analyzer` (which covers both
        plain SSH auth logs and HBEC OTel JSONL logs), route `.jsonl` / JSON
        targets to `hbec-auth-detector` and plain-text syslog/SSH targets to
        `baseline-ssh-detector`, honoring ADR-008 (`live.py` over reference)
        for each detector independently.
        """
        if target_str and self.id == "auth-log-analyzer":
            p = Path(target_str).expanduser()
            is_jsonl = p.suffix.lower() == ".jsonl"
            if not is_jsonl and p.is_file():
                try:
                    with p.open("r", errors="ignore") as fh:
                        for line in fh:
                            stripped = line.strip()
                            if stripped:
                                is_jsonl = stripped.startswith("{")
                                break
                except OSError:
                    pass
            rel = (
                "lab/tools/hbec-auth-detector/detect.py"
                if is_jsonl
                else "lab/tools/baseline-ssh-detector/detect.py"
            )
            ref = (root / rel).resolve()
            live = ref.with_name("live.py")
            if live.exists():
                return live, "live"
            return ref, "reference"
        return self.resolve_executable(root)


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


DOCKER_TOOLS: tuple[SecurityTool, ...] = (
    SecurityTool(
        id="gitleaks",
        name="Gitleaks Secret Scanner",
        category="Repo / Config",
        runtime="docker",
        description="Industry-grade secret scanner (zricethezav/gitleaks, offline read-only container)",
        reference_script="tools/gitleaks/scan.py",
        target_types=("codebase",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="trivy",
        name="Trivy Vuln & Misconfig",
        category="Dependencies / IaC",
        runtime="docker",
        description="CVE, secret & IaC misconfiguration scanner (aquasec/trivy fs)",
        reference_script="tools/trivy/scan.py",
        target_types=("codebase",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="semgrep",
        name="Semgrep SAST",
        category="Codebase AST",
        runtime="docker",
        description="Multi-language static analysis with p/security-audit rules (semgrep/semgrep)",
        reference_script="tools/semgrep/scan.py",
        target_types=("codebase",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="nuclei",
        name="Nuclei Web Scanner",
        category="HTTP / Network",
        runtime="docker",
        description="Template-based live web vulnerability & misconfig scanner (projectdiscovery/nuclei)",
        reference_script="tools/nuclei/scan.py",
        target_types=("url",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="katana",
        name="Katana Web Crawler",
        category="HTTP / Recon",
        runtime="docker",
        description="Crawls SPAs & parses JS bundles to uncover API routes and hidden endpoints (projectdiscovery/katana)",
        reference_script="tools/katana/scan.py",
        target_types=("url",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="ffuf",
        name="FFUF Endpoint Fuzzer",
        category="HTTP / Fuzzing",
        runtime="docker",
        description="Fast content/endpoint discovery with automatic soft-404 calibration (secsi/ffuf)",
        reference_script="tools/ffuf/scan.py",
        target_types=("url",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="testssl",
        name="testssl.sh TLS Auditor",
        category="TLS / Crypto",
        runtime="docker",
        description="Full TLS cipher, protocol, certificate, HSTS, and crypto vulnerability audit (drwetter/testssl.sh)",
        reference_script="tools/testssl/scan.py",
        target_types=("url",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="naabu",
        name="Naabu Port Scanner",
        category="Network / Ports",
        runtime="docker",
        description="Fast TCP connect port discovery for exposed services under --cap-drop=ALL (projectdiscovery/naabu)",
        reference_script="tools/naabu/scan.py",
        target_types=("url",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="zap",
        name="OWASP ZAP Web Scanner",
        category="HTTP / DAST",
        runtime="docker",
        description="Passive + baseline dynamic web application security scanner (ghcr.io/zaproxy/zaproxy:stable)",
        reference_script="tools/zap/scan.py",
        target_types=("url",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="grype",
        name="Grype Dependency CVE Scanner",
        category="Dependencies / SBOM",
        runtime="docker",
        description="Package & dependency CVE scanner with a second vuln DB alongside Trivy (anchore/grype), offline via a cached DB volume",
        reference_script="tools/grype/scan.py",
        target_types=("codebase",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="checkov",
        name="Checkov IaC Misconfig",
        category="IaC / Misconfig",
        runtime="docker",
        description="Infrastructure-as-Code misconfiguration scanner for Terraform, K8s, Dockerfile, CloudFormation, Helm & GitHub Actions (bridgecrew/checkov), fully offline",
        reference_script="tools/checkov/scan.py",
        target_types=("codebase",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="hadolint",
        name="Hadolint Dockerfile Linter",
        category="Containers / Dockerfile",
        runtime="docker",
        description="Dockerfile security & best-practice linter — catches root containers, unpinned base images, and secret-leaking build steps (hadolint/hadolint), offline",
        reference_script="tools/hadolint/scan.py",
        target_types=("codebase",),
        probe_target_tools=(),
    ),
    SecurityTool(
        id="trufflehog",
        name="TruffleHog Secret Detector",
        category="Repo / Config",
        runtime="docker",
        description="Filesystem secret detection with 800+ detectors, complementing Gitleaks (trufflesecurity/trufflehog); runs offline with verification disabled",
        reference_script="tools/trufflehog/scan.py",
        target_types=("codebase",),
        probe_target_tools=(),
    ),
)

DOCKER_TOOL_IMAGES: dict[str, str] = {
    "gitleaks": "zricethezav/gitleaks:latest",
    "trivy": "aquasec/trivy:latest",
    "semgrep": "semgrep/semgrep:latest",
    "nuclei": "projectdiscovery/nuclei:latest",
    "katana": "projectdiscovery/katana:latest",
    "ffuf": "secsi/ffuf:latest",
    "testssl": "drwetter/testssl.sh:latest",
    "naabu": "projectdiscovery/naabu:latest",
    "zap": "ghcr.io/zaproxy/zaproxy:stable",
    "grype": "anchore/grype:latest",
    "checkov": "bridgecrew/checkov:latest",
    "hadolint": "hadolint/hadolint:latest",
    "trufflehog": "trufflesecurity/trufflehog:latest",
}

# Trivial, offline, no-target invocation per Docker tool used by the sandbox
# readiness smoke test (sandbox.runner.smoke_test). Each must exit 0 under the
# hardened contract (cap-drop=ALL, read-only rootfs, network=none) purely from a
# version/help probe — no mounts, no DB, no network.
DOCKER_TOOL_SMOKE: dict[str, list[str]] = {
    "gitleaks": ["version"],
    "trivy": ["--version"],
    "semgrep": ["--version"],
    "nuclei": ["-version"],
    "katana": ["-version"],
    "ffuf": ["-V"],
    "testssl": ["--version"],
    "naabu": ["-version"],
    "zap": ["zap-baseline.py", "-h"],
    "grype": ["version"],
    "checkov": ["--version"],
    # hadolint's image has no ENTRYPOINT, so the binary must be named explicitly.
    "hadolint": ["hadolint", "--version"],
    "trufflehog": ["--version"],
}


def smoke_command(tool_id: str) -> list[str]:
    """Return the offline readiness-probe argv for a Docker tool, or []."""
    return list(DOCKER_TOOL_SMOKE.get(tool_id, ()))


ALL_TOOLS: tuple[SecurityTool, ...] = FIRST_WAVE_TOOLS + DOCKER_TOOLS


def list_tools(*, include_docker: bool = True) -> list[SecurityTool]:
    return list(ALL_TOOLS if include_docker else FIRST_WAVE_TOOLS)


def get_tool(tool_id: str) -> SecurityTool | None:
    for tool in ALL_TOOLS:
        if tool.id == tool_id:
            return tool
    return None
