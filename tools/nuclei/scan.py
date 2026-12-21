#!/usr/bin/env python3
"""Frugal Docker-backed Nuclei Live Web Vulnerability & Misconfig Scanner wrapper.

Runs `projectdiscovery/nuclei:latest` against a target URL (HTTP/HTTPS)
focused on non-destructive header, TLS, CORS, exposure, and misconfiguration
templates. Caches templates in `frugal-nuclei-templates`.

Usage: scan.py <http-or-https-url>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402
import scope  # noqa: E402

IMAGE = "projectdiscovery/nuclei:latest"
CACHE_VOLUME = ("frugal-nuclei-templates", "/root/nuclei-templates")


def parse_nuclei_jsonl(raw_output: str) -> list[dict]:
    findings: list[dict] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        tid = item.get("template-id") or "nuclei"
        info = item.get("info") or {}
        sev = str(info.get("severity") or "info").upper()
        name = str(info.get("name") or tid)
        matched = str(item.get("matched-at") or item.get("host") or "")
        findings.append({
            "template_id": tid,
            "severity": sev,
            "name": name,
            "matched_at": matched,
        })
    return findings


def analyze(target_url: str, scope_policy: dict | None = None) -> tuple[int, list[dict], str | None]:
    if not target_url.startswith(("http://", "https://")):
        return 2, [], f"nuclei requires an http:// or https:// URL (got: {target_url})"

    allowed, reason = scope.validate_target(target_url, policy=scope_policy)
    if not allowed:
        return 2, [], f"SCOPE BLOCKED: {reason}"

    res = docker_runner.run_docker_tool(
        IMAGE,
        [
            "-u",
            target_url,
            "-jsonl",
            "-silent",
            "-severity",
            "low,medium,high,critical",
            "-tags",
            "headers,misconfig,exposure,cors,ssl",
            "-timeout",
            "10",
            "-retries",
            "1",
        ],
        cache_volume=CACHE_VOLUME,
        network_mode="bridge",
        target=target_url,
        scope_policy=scope_policy,
        timeout=240,
    )
    if not res.ok:
        return 2, [], res.error
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["nuclei exited non-zero"]
        return res.returncode, [], err[0]

    return 0, parse_nuclei_jsonl(res.stdout), None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <http-or-https-url>")
        sys.exit(1)

    target_arg = sys.argv[1]
    rc, hits, err = analyze(target_arg)
    print(f"Frugal Nuclei Web Scanner [docker:{IMAGE}] (target={target_arg})\n")
    if err:
        print(f"  ERROR: {err}", file=sys.stderr)
        sys.exit(rc or 1)
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [nuclei:{h['severity']}:{h['template_id']}] {h['name']} ({h['matched_at']})")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
