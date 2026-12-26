#!/usr/bin/env python3
"""Frugal Docker-backed Gitleaks Secret Scanner wrapper.

Runs `zricethezav/gitleaks:latest` in a read-only, network-isolated container
(`--network=none`) and emits Frugal-formatted `ALERT:` lines.

Usage: scan.py <file-or-dir-path>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402

IMAGE = "zricethezav/gitleaks:latest"
# Ships gitleaks' full default ruleset plus path excludes so a monorepo scan finishes.
CONFIG_FILE = Path(__file__).resolve().parent / "frugal-gitleaks.toml"
# Root inside the sandbox drops all caps, so it cannot read 0600 repo files; add
# back only the read-only override. The mount is read-only and the network is off.
CAP_ADD = ("DAC_READ_SEARCH",)
# Skip single files above this size (built bundles, media, DB dumps) — secrets
# live in source, and reading gigabytes of binaries is what made this never finish.
MAX_TARGET_MB = 5


def _mask_secret(raw: str) -> str:
    if not raw:
        return "***"
    if len(raw) <= 8:
        return raw[:2] + "..."
    return raw[:6] + "..." + raw[-2:]


def parse_gitleaks_json(raw_json: str, host_root: Path) -> list[dict]:
    raw_json = raw_json.strip()
    if not raw_json or raw_json == "null":
        return []
    start = raw_json.find("[")
    if start == -1:
        return []
    raw_json = raw_json[start:]
    try:
        items = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []

    findings: list[dict] = []
    for item in items:
        rule_id = item.get("RuleID") or "secret"
        file_path = str(item.get("File") or "")
        if file_path.startswith("/target/"):
            rel = file_path[len("/target/"):]
            file_path = str(host_root) if host_root.is_file() else str(host_root / rel)
        line = item.get("StartLine") or 0
        secret = _mask_secret(str(item.get("Secret") or item.get("Match") or ""))
        findings.append({
            "rule": rule_id,
            "file": file_path,
            "line": line,
            "snippet": secret,
        })
    return findings


def analyze(target_path: str) -> tuple[int, list[dict], str | None]:
    target = Path(target_path).expanduser().resolve()
    container_source = f"/target/{target.name}" if target.is_file() else "/target"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    mounts = [(CONFIG_FILE, "/frugal-gitleaks.toml", True)] if CONFIG_FILE.exists() else None
    config_args = ["--config", "/frugal-gitleaks.toml"] if mounts else []
    res = docker_runner.run_docker_tool(
        IMAGE,
        [
            "detect",
            "--source",
            container_source,
            "--no-git",
            "--no-banner",
            *config_args,
            "--max-target-megabytes",
            str(MAX_TARGET_MB),
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--exit-code",
            "0",
            "--log-level",
            "error",
        ],
        mount_path=target,
        mounts=mounts,
        cap_add=CAP_ADD,
        network_mode="none",
        timeout=240,
        on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True)
    )
    if not res.ok:
        return 2, [], res.error
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["gitleaks exited non-zero"]
        return res.returncode, [], err[0]

    return 0, parse_gitleaks_json(res.stdout, target), None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path>")
        sys.exit(1)

    target_arg = sys.argv[1]
    rc, hits, err = analyze(target_arg)
    print(f"Frugal Gitleaks Scanner [docker:{IMAGE}] (target={target_arg})\n")
    if err:
        print(f"  ERROR: {err}", file=sys.stderr)
        sys.exit(rc or 1)
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [gitleaks:{h['rule']}] secret in {h['file']}:{h['line']} ({h['snippet']})")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
