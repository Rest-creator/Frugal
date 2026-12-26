#!/usr/bin/env python3
"""Frugal Docker-backed Checkov Infrastructure-as-Code misconfig scanner wrapper.

Runs `bridgecrew/checkov:latest` against a read-only mounted target directory
with its bundled policy set — Terraform, CloudFormation, Kubernetes, Dockerfile,
Helm, Serverless, ARM and GitHub-Actions misconfigurations — fully offline
(`--network=none`, `--skip-download` so it never fetches remote policies or talks
to the Bridgecrew platform).

Usage: scan.py <file-or-dir-path>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402

IMAGE = "bridgecrew/checkov:latest"
CAP_ADD = ("DAC_READ_SEARCH",)
ENV = {"HOME": "/tmp"}
# Vendored / build / dependency trees have no first-party IaC worth flagging and
# only slow the walk. Checkov takes repeatable `--skip-path` regexes.
SKIP_PATHS = (
    ".git", "node_modules", ".venv", "venv", "virtualenv", "site-packages",
    "dist", "build", ".next", "vendor", "__pycache__", ".terraform",
    ".dart_tool", "Pods", ".gradle", ".idea", ".mypy_cache", ".pytest_cache",
)


def parse_checkov_json(raw_json: str) -> list[dict]:
    raw_json = raw_json.strip()
    if not raw_json:
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []

    # checkov emits a single object for one framework, or a list of them.
    blocks = data if isinstance(data, list) else [data]
    findings: list[dict] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        check_type = str(block.get("check_type") or "iac")
        results = block.get("results") or {}
        for fc in results.get("failed_checks") or []:
            cid = fc.get("check_id") or "CKV"
            name = str(fc.get("check_name") or cid)
            fpath = str(fc.get("file_path") or "")
            rng = fc.get("file_line_range") or []
            line = rng[0] if rng else 0
            sev = str(fc.get("severity") or "MEDIUM").upper()
            findings.append({
                "kind": check_type,
                "severity": sev if sev != "NONE" else "MEDIUM",
                "id": cid,
                "target": f"{fpath}:{line}" if fpath else check_type,
                "detail": name[:140],
            })
    return findings


def analyze(target_path: str) -> tuple[int, list[dict], str | None]:
    target = Path(target_path).expanduser().resolve()
    container_source = f"/target/{target.name}" if target.is_file() else "/target"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    args = [
        "-d" if target.is_dir() else "-f", container_source,
        "-o", "json",
        "--compact",
        "--quiet",
        "--skip-download",
    ]
    for sp in SKIP_PATHS:
        args.extend(["--skip-path", sp])

    res = docker_runner.run_docker_tool(
        IMAGE,
        args,
        mount_path=target,
        cap_add=CAP_ADD,
        env=ENV,
        network_mode="none",
        timeout=240,
        on_line=lambda stream, line: (
            print(line, file=sys.stderr, flush=True) if stream == "stderr" else None
        ),
    )
    if not res.ok:
        return 2, [], res.error
    # checkov exits 1 when it finds failing checks — that's a successful scan, not
    # an error. Only treat it as a failure if we also got no parseable JSON.
    findings = parse_checkov_json(res.stdout)
    if res.returncode not in (0, 1) and not findings:
        tail = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["checkov error"]
        return res.returncode, [], tail[0]
    return 0, findings, None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path>")
        sys.exit(1)

    target_arg = sys.argv[1]
    rc, hits, err = analyze(target_arg)
    print(f"Frugal Checkov IaC Scanner [docker:{IMAGE}] (target={target_arg})\n")
    if err:
        print(f"  ERROR: {err}", file=sys.stderr)
        sys.exit(rc or 1)
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [checkov:{h['kind']}:{h['severity']}:{h['id']}] {h['target']} — {h['detail']}")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
