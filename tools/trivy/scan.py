#!/usr/bin/env python3
"""Frugal Docker-backed Trivy Vulnerability, Secret & Misconfig Scanner wrapper.

Runs `aquasec/trivy:latest fs` against a read-only mounted target directory,
caching the vulnerability DB in a persistent Docker volume (`frugal-trivy-cache`)
so repeated scans are fast.

Usage: scan.py <file-or-dir-path>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402

IMAGE = "aquasec/trivy:latest"
CACHE_VOLUME = ("frugal-trivy-cache", "/root/.cache")
# Root inside the sandbox drops all caps, so it cannot read 0600 repo files (e.g.
# docker/keys/*.pem) and trivy aborts the whole walk on the first one. Add back only
# the read-only override; the mount is read-only and the network is off.
CAP_ADD = ("DAC_READ_SEARCH",)
# Bare names only match at the scan root; `**/` is needed to skip nested directories.
SKIP_DIRS = (
    "**/.git", "**/node_modules", "**/.venv", "**/venv", "**/virtualenv",
    "**/site-packages", "**/dist", "**/build", "**/.next", "**/vendor",
    "**/.ruff_cache", "**/.mypy_cache", "**/.pytest_cache", "**/__pycache__",
    "**/.dart_tool", "**/Pods", "**/.gradle", "**/.terraform", "**/.idea",
)


def parse_trivy_json(raw_json: str, host_root: Path) -> list[dict]:
    raw_json = raw_json.strip()
    if not raw_json:
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []

    findings: list[dict] = []
    for result in data.get("Results") or []:
        target_name = str(result.get("Target") or "")
        for v in result.get("Vulnerabilities") or []:
            sev = str(v.get("Severity") or "UNKNOWN").upper()
            vid = v.get("VulnerabilityID") or "CVE-UNKNOWN"
            pkg = v.get("PkgName") or "pkg"
            ver = v.get("InstalledVersion") or "?"
            fixed = v.get("FixedVersion") or "unfixed"
            findings.append({
                "kind": "vuln",
                "severity": sev,
                "id": vid,
                "target": target_name,
                "detail": f"{pkg}@{ver} (fix: {fixed})",
            })
        for s in result.get("Secrets") or []:
            sev = str(s.get("Severity") or "HIGH").upper()
            rid = s.get("RuleID") or "secret"
            line = s.get("StartLine") or 0
            title = s.get("Title") or rid
            findings.append({
                "kind": "secret",
                "severity": sev,
                "id": rid,
                "target": f"{target_name}:{line}",
                "detail": title,
            })
        for m in result.get("Misconfigurations") or []:
            if str(m.get("Status") or "").upper() == "PASS":
                continue
            sev = str(m.get("Severity") or "MEDIUM").upper()
            mid = m.get("ID") or "MISCONFIG"
            title = m.get("Title") or mid
            findings.append({
                "kind": "misconfig",
                "severity": sev,
                "id": mid,
                "target": target_name,
                "detail": title,
            })
    return findings


def analyze(target_path: str) -> tuple[int, list[dict], str | None]:
    target = Path(target_path).expanduser().resolve()
    container_source = f"/target/{target.name}" if target.is_file() else "/target"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    res = docker_runner.run_docker_tool(
        IMAGE,
        [
            "fs",
            "--scanners",
            "vuln,secret,misconfig",
            "--severity",
            "MEDIUM,HIGH,CRITICAL",
            "--skip-db-update",
            "--skip-java-db-update",
            "--offline-scan",
            "--skip-dirs",
            ",".join(SKIP_DIRS),
            "--format",
            "json",
            "--quiet",
            container_source,
        ],
        mount_path=target,
        cache_volume=CACHE_VOLUME,
        cap_add=CAP_ADD,
        network_mode="none",
        timeout=240,
        on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True)
    )
    if not res.ok:
        return 2, [], res.error
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["trivy exited non-zero"]
        return res.returncode, [], err[0]

    return 0, parse_trivy_json(res.stdout, target), None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path>")
        sys.exit(1)

    target_arg = sys.argv[1]
    rc, hits, err = analyze(target_arg)
    print(f"Frugal Trivy Scanner [docker:{IMAGE}] (target={target_arg})\n")
    if err:
        print(f"  ERROR: {err}", file=sys.stderr)
        sys.exit(rc or 1)
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [trivy:{h['kind']}:{h['severity']}:{h['id']}] {h['target']} — {h['detail']}")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
