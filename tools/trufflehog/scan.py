#!/usr/bin/env python3
"""Frugal Docker-backed TruffleHog filesystem secret scanner wrapper.

Runs `trufflesecurity/trufflehog:latest filesystem` against a read-only mounted
target directory with its 800+ detectors. It complements Gitleaks (regex/entropy)
with structured, per-credential detectors. Live credential *verification* needs
the network, which the sandbox denies (`--network=none`), so this runs with
`--no-verification`; findings are reported as unverified candidate secrets.
`--no-update` keeps it from phoning home for a self-update.

Usage: scan.py <file-or-dir-path>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402

IMAGE = "trufflesecurity/trufflehog:latest"
CAP_ADD = ("DAC_READ_SEARCH",)
ENV = {"HOME": "/tmp"}
# Without excludes, trufflehog crawls .git / node_modules and times out on large
# monorepos (it ran >240s on the 12GB HBEC). This regex file (one pattern/line,
# matched against paths) is mounted read-only and passed via --exclude-paths.
EXCLUDE_FILE = Path(__file__).resolve().parent / "exclude-paths.txt"
EXCLUDE_MOUNT = "/cfg/exclude-paths.txt"


def parse_trufflehog_jsonl(raw_output: str, host_root: Path) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple] = set()
    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        detector = obj.get("DetectorName")
        if not detector:  # log line, not a finding
            continue
        meta = (((obj.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {})
        fpath = str(meta.get("file") or "")
        if fpath.startswith("/target/"):
            rel = fpath[len("/target/"):]
            fpath = str(host_root) if host_root.is_file() else str(host_root / rel)
        line_no = meta.get("line") or 0
        verified = bool(obj.get("Verified"))
        key = (detector, fpath, line_no)
        if key in seen:
            continue
        seen.add(key)
        tag = "verified-secret" if verified else "secret"
        findings.append({
            "kind": tag,
            "severity": "CRITICAL" if verified else "HIGH",
            "id": str(detector),
            "target": f"{fpath}:{line_no}" if fpath else str(detector),
            "detail": f"{detector} credential{' (VERIFIED live)' if verified else ' (unverified)'}",
        })
    return findings


def analyze(target_path: str) -> tuple[int, list[dict], str | None]:
    target = Path(target_path).expanduser().resolve()
    container_source = f"/target/{target.name}" if target.is_file() else "/target"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    tool_args = ["filesystem", container_source, "--json", "--no-verification", "--no-update"]
    mounts = None
    if EXCLUDE_FILE.exists():
        tool_args[2:2] = ["--exclude-paths", EXCLUDE_MOUNT]  # insert before --json
        mounts = [(EXCLUDE_FILE, EXCLUDE_MOUNT, True)]

    res = docker_runner.run_docker_tool(
        IMAGE,
        tool_args,
        mount_path=target,
        mounts=mounts,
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
    if res.returncode != 0:
        tail = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["trufflehog exited non-zero"]
        return res.returncode, [], tail[0]
    return 0, parse_trufflehog_jsonl(res.stdout, target), None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path>")
        sys.exit(1)

    target_arg = sys.argv[1]
    rc, hits, err = analyze(target_arg)
    print(f"Frugal TruffleHog Scanner [docker:{IMAGE}] (target={target_arg})\n")
    if err:
        print(f"  ERROR: {err}", file=sys.stderr)
        sys.exit(rc or 1)
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [trufflehog:{h['kind']}:{h['severity']}:{h['id']}] {h['target']} — {h['detail']}")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
