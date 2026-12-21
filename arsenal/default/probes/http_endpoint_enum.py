#!/usr/bin/env python3
"""Frugal Default Probe Script: HTTP Endpoint & Method Enumeration (stdlib-only).

Adheres to Frugal's V1 probe CLI & JSONL output contract:
  python3 http_endpoint_enum.py --target <url> --profile <json> --out <jsonl>

Probes a bounded set of common sensitive/diagnostic paths within rate, jitter,
and duration caps. Emits one JSON object per line to `--out`:
  - type="finding"  : exposed sensitive path or misconfiguration
  - type="surface"  : live reachable endpoint discovered (feeds downstream chains)
  - type="friction" : WAF 403, rate-limit 429, auth barrier 401, or inconclusive error
  - type="health"   : per-probe latency & HTTP status telemetry for circuit breaker
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urljoin

PROBE_META = {
    "id": "http_endpoint_enum",
    "kind": "probe",
    "version": "1.0.0",
    "target_types": ["url"],
    "description": "Probes common sensitive/diagnostic HTTP endpoints within rate & jitter caps.",
    "angle_summary": "paths=/,.env,/.git/HEAD,/admin,/api,/health,/robots.txt,/swagger.json; methods=GET",
}

DEFAULT_PATHS = [
    "/",
    "/robots.txt",
    "/health",
    "/api",
    "/admin",
    "/swagger.json",
    "/.env",
    "/.git/HEAD",
]

SENSITIVE_PATHS = {"/.env", "/.git/HEAD", "/swagger.json", "/admin"}


def _load_profile(profile_arg: str | None) -> dict:
    if not profile_arg:
        return {}
    p = Path(profile_arg)
    if p.is_file():
        return json.loads(p.read_text())
    return json.loads(profile_arg)


def _probe_url(url: str, method: str, headers: dict[str, str], timeout_s: float) -> tuple[int, int, str, dict]:
    req = urllib.request.Request(url, method=method, headers=headers)
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = resp.read(512).decode("utf-8", errors="replace")
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return resp.status, elapsed_ms, body, dict(resp.headers.items())
    except urllib.error.HTTPError as err:
        body = err.read(512).decode("utf-8", errors="replace") if err.fp else ""
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return int(err.code), elapsed_ms, body, dict(err.headers.items())
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return 0, elapsed_ms, str(exc), {}


def run_probe(target: str, profile: dict, out_path: Path) -> int:
    angle = profile.get("angle", profile)
    paths = angle.get("paths") or DEFAULT_PATHS
    methods = angle.get("methods") or ["GET"]
    headers = {"User-Agent": "FrugalProbe/1.0"}
    headers.update(angle.get("headers") or {})
    max_rps = float(angle.get("max_rps") or 5.0)
    min_interval = 1.0 / max(max_rps, 0.1)
    jitter_ms = angle.get("jitter_ms") or [0, 100]
    timeout_s = float(angle.get("timeout_s") or 10.0)
    max_duration_s = float(angle.get("max_duration_s") or 60.0)

    events: list[dict] = []
    started = time.monotonic()
    base = target.rstrip("/") + "/"

    for rel_path in paths:
        for method in methods:
            if (time.monotonic() - started) >= max_duration_s:
                break
            url = urljoin(base, rel_path.lstrip("/"))
            status, latency_ms, body, resp_headers = _probe_url(url, method, headers, timeout_s)
            events.append({
                "type": "health",
                "url": url,
                "method": method,
                "status_code": status,
                "latency_ms": latency_ms,
            })

            if status == 0:
                events.append({
                    "type": "friction",
                    "friction_type": "inconclusive_signal",
                    "location": url,
                    "status_code": 0,
                    "evidence_summary": f"Connection error on {method} {url}: {body[:200]}",
                    "suggested_upgrade_kind": "tool_profile",
                })
            elif status == 429:
                events.append({
                    "type": "friction",
                    "friction_type": "rate_limited",
                    "location": url,
                    "status_code": 429,
                    "evidence_summary": f"HTTP 429 rate-limited on {method} {url} (Retry-After={resp_headers.get('Retry-After', '-')})",
                    "suggested_upgrade_kind": "tool_profile",
                })
            elif status == 403:
                events.append({
                    "type": "friction",
                    "friction_type": "waf_blocked",
                    "location": url,
                    "status_code": 403,
                    "evidence_summary": f"HTTP 403 blocked on {method} {url}",
                    "suggested_upgrade_kind": "tool_profile",
                })
            elif status == 401:
                events.append({
                    "type": "friction",
                    "friction_type": "auth_barrier",
                    "location": url,
                    "status_code": 401,
                    "evidence_summary": f"HTTP 401 auth required on {method} {url} (WWW-Authenticate={resp_headers.get('WWW-Authenticate', '-')})",
                    "suggested_upgrade_kind": "probe_script",
                })
            elif 200 <= status < 300:
                events.append({
                    "type": "surface",
                    "url": url,
                    "path": rel_path,
                    "status_code": status,
                })
                if rel_path in SENSITIVE_PATHS:
                    sev = "critical" if rel_path in {"/.env", "/.git/HEAD"} else "medium"
                    events.append({
                        "type": "finding",
                        "vuln_class": "sensitive_endpoint_exposure",
                        "title": f"Sensitive endpoint accessible ({rel_path})",
                        "severity": sev,
                        "location": url,
                        "tool_id": "http_endpoint_enum",
                        "evidence": {"snippet": f"HTTP {status} on {method} {url}: {body[:200]}", "artifact": str(out_path)},
                        "remediation": f"Restrict public access to {rel_path} at the reverse proxy or application layer.",
                    })

            extra_jitter = random.uniform(jitter_ms[0], jitter_ms[1]) / 1000.0 if len(jitter_ms) == 2 else 0.0
            sleep_s = max(min_interval, extra_jitter)
            if sleep_s > 0:
                time.sleep(min(sleep_s, 1.0))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(json.dumps(e) for e in events) + ("\n" if events else ""))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Frugal HTTP endpoint enumeration probe.")
    parser.add_argument("--target", required=True, help="Target http:// or https:// URL.")
    parser.add_argument("--profile", default=None, help="JSON profile path or inline JSON.")
    parser.add_argument("--out", required=True, type=Path, help="Output JSONL path.")
    args = parser.parse_args(argv)
    profile = _load_profile(args.profile)
    return run_probe(args.target, profile, args.out)


if __name__ == "__main__":
    sys.exit(main())
