#!/usr/bin/env python3
"""Frugal Docker-backed Semgrep Multi-Language SAST wrapper.

Runs `semgrep/semgrep:latest` against a read-only mounted target directory
using `p/security-audit` rules (with telemetry/metrics disabled).

Usage: scan.py <file-or-dir-path>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402

IMAGE = "semgrep/semgrep:latest"
# Offline ruleset: p/security-audit is fetched once by tools/semgrep/update_rules.py
# into this volume, so scans run under --network=none (a codebase target authorizes
# no network, and the scope gate correctly blocks bridge networking for it).
RULES_VOLUME = ("frugal-semgrep-rules", "/rules")
RULES_CONFIG = "/rules/security-audit.yaml"
CAP_ADD = ("DAC_READ_SEARCH",)
# HOME/SEMGREP_SETTINGS_FILE point at the writable tmpfs so the read-only rootfs
# doesn't trip semgrep's startup; metrics off = no telemetry callouts.
ENV = {"HOME": "/tmp", "SEMGREP_SETTINGS_FILE": "/tmp/semgrep-settings.yml"}
# Heavy vendored/build/VCS trees: no first-party source, only slow the scan.
EXCLUDES = (
    ".git", "node_modules", ".venv", "venv", "site-packages", "dist", "build",
    ".next", "vendor", "__pycache__", ".dart_tool", "Pods", ".gradle",
    ".terraform", ".mypy_cache", ".pytest_cache", ".ruff_cache",
)


def parse_semgrep_json(raw_json: str, host_root: Path) -> list[dict]:
    raw_json = raw_json.strip()
    if not raw_json:
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []

    findings: list[dict] = []
    for item in data.get("results") or []:
        check_id = item.get("check_id") or "semgrep"
        path = str(item.get("path") or "")
        if path.startswith("/target/"):
            rel = path[len("/target/"):]
            path = str(host_root) if host_root.is_file() else str(host_root / rel)
        line = (item.get("start") or {}).get("line") or 0
        extra = item.get("extra") or {}
        sev = str(extra.get("severity") or "WARNING").upper()
        msg = str(extra.get("message") or check_id).splitlines()[0][:140]
        findings.append({
            "rule": check_id,
            "severity": sev,
            "file": path,
            "line": line,
            "message": msg,
        })
    return findings


def analyze(target_path: str) -> tuple[int, list[dict], str | None]:
    target = Path(target_path).expanduser().resolve()
    container_source = f"/target/{target.name}" if target.is_file() else "/target"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    args = [
        "semgrep", "scan",
        "--config", RULES_CONFIG,
        "--json", "--quiet", "--metrics=off",
    ]
    for ex in EXCLUDES:
        args.extend(["--exclude", ex])
    args.append(container_source)

    res = docker_runner.run_docker_tool(
        IMAGE,
        args,
        mount_path=target,
        cache_volume=RULES_VOLUME,
        cap_add=CAP_ADD,
        env=ENV,
        network_mode="none",
        timeout=240,
        on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True)
    )
    if not res.ok:
        return 2, [], res.error
    if res.returncode not in (0, 1):
        err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["semgrep exited with error"]
        hint = err[0]
        blob = (res.stderr or "") + (res.stdout or "")
        if "security-audit.yaml" in blob or "No config" in blob or "not found" in blob.lower():
            hint = "offline ruleset missing — run `python tools/semgrep/update_rules.py`"
        return res.returncode, [], hint

    return 0, parse_semgrep_json(res.stdout, target), None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path>")
        sys.exit(1)

    target_arg = sys.argv[1]
    rc, hits, err = analyze(target_arg)
    print(f"Frugal Semgrep SAST [docker:{IMAGE}] (target={target_arg})\n")
    if err:
        print(f"  ERROR: {err}", file=sys.stderr)
        sys.exit(rc or 1)
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [semgrep:{h['severity']}:{h['rule']}] {h['file']}:{h['line']} — {h['message']}")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
