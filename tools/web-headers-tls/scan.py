#!/usr/bin/env python3
"""Frugal Web Headers & TLS Auditor — V1 baseline native tool (stdlib-only).

Inspects either:
  - A live HTTP/HTTPS URL (`http://...` or `https://...`), OR
  - An offline HTTP response headers fixture file (for deterministic probing
    and IEM benchmarking).

Naive V1 baseline catches:
  - Missing `Strict-Transport-Security` (HSTS)
  - Missing `X-Content-Type-Options: nosniff`

Deliberately misses (for Frugal's self-learning prober/IGM to discover):
  - Dangerous CORS misconfiguration: `Access-Control-Allow-Origin: *` combined
    with `Access-Control-Allow-Credentials: true`

Pristine reference artifact — deploy_actor writes approved upgrades to sibling
`live.py` (ADR-008).

Usage: scan.py <url-or-headers-fixture-file> [threshold]
"""
from __future__ import annotations

import sys
import urllib.error
import urllib.request
from pathlib import Path


def _load_headers(target: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    if target.startswith(("http://", "https://")):
        req = urllib.request.Request(target, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                for k, v in resp.headers.items():
                    headers[k.lower()] = v.strip()
        except urllib.error.HTTPError as err:
            for k, v in err.headers.items():
                headers[k.lower()] = v.strip()
        return headers

    p = Path(target)
    if p.is_file():
        for line in p.read_text(errors="ignore").splitlines():
            if ":" in line and not line.upper().startswith("HTTP/"):
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
    return headers


def analyze(target: str, threshold: int = 1) -> list[dict]:
    headers = _load_headers(target)
    if not headers:
        return []

    findings: list[dict] = []
    if "strict-transport-security" not in headers:
        findings.append({
            "rule": "missing_hsts",
            "detail": "Missing Strict-Transport-Security (HSTS) header",
        })
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append({
            "rule": "missing_nosniff",
            "detail": "Missing or weak X-Content-Type-Options (expected 'nosniff')",
        })
    return findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <url-or-headers-fixture-file> [threshold]")
        sys.exit(1)

    target_arg = sys.argv[1]
    threshold = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    hits = analyze(target_arg, threshold)

    print(f"Frugal Web Headers & TLS Auditor (target={target_arg})\n")
    if hits:
        for h in hits:
            print(f"  ALERT: [{h['rule']}] {h['detail']}")
    else:
        print("  (none)")
