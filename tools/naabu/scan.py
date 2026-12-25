#!/usr/bin/env python3
"""Frugal Docker-backed Naabu TCP Port Scanner wrapper.

Uses TCP connect scanning (`-scan-type c`) so it runs safely inside Frugal's
hardened `--cap-drop=ALL` sandbox without requiring `CAP_NET_RAW`.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402
import scope  # noqa: E402

IMAGE = "projectdiscovery/naabu:latest"
SENSITIVE_PORTS = {22, 23, 3306, 5432, 6379, 27017, 9200, 2375, 8080, 8443, 9000, 9090}


def parse_naabu_jsonl(raw_output: str) -> list[dict]:
    """Extract unique open `(host, port)` records from naabu JSONL output."""
    seen: set[tuple[str, int]] = set()
    hits: list[dict] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = str(item.get("host") or "").strip()
        ip = str(item.get("ip") or "").strip()
        port = item.get("port")
        if not host or not isinstance(port, int):
            continue
        key = (host, port)
        if key in seen:
            continue
        seen.add(key)
        hits.append({
            "host": host,
            "ip": ip,
            "port": port,
            "sensitive": port in SENSITIVE_PORTS,
        })
    return hits


def build_naabu_args(
    host: str,
    *,
    rate_limit: int = 2,
    concurrency: int = 2,
    req_timeout_s: int = 5,
) -> list[str]:
    return [
        "-host", host,
        "-scan-type", "c",
        "-top-ports", "100",
        "-json",
        "-silent",
        "-rate", str(max(10, int(rate_limit) * 10)),
        "-c", str(max(1, min(int(concurrency), 10))),
        "-timeout", str(max(500, min(int(req_timeout_s) * 1000, 10000))),
    ]


def analyze(
    target_url: str,
    scope_policy: dict | None = None,
    *,
    rate_limit: int = 2,
    concurrency: int = 2,
    req_timeout_s: int = 5,
    max_duration_s: int = 25,
) -> tuple[int, list[dict], str | None]:
    if not target_url.startswith(("http://", "https://")):
        return 2, [], f"naabu requires an http:// or https:// URL (got: {target_url})"

    parsed = urlparse(target_url)
    host = parsed.hostname
    if not host:
        return 2, [], f"Could not extract hostname from target: {target_url}"

    allowed, reason = scope.validate_target(target_url, policy=scope_policy)
    if not allowed:
        return 2, [], f"SCOPE BLOCKED: {reason}"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    container_timeout = max(10, min(int(max_duration_s), 45))
    res = docker_runner.run_docker_tool(
        IMAGE,
        build_naabu_args(host, rate_limit=rate_limit, concurrency=concurrency, req_timeout_s=req_timeout_s),
        network_mode="bridge",
        target=target_url,
        scope_policy=scope_policy,
        timeout=container_timeout,
        on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True),
    )
    hits = parse_naabu_jsonl(res.stdout)
    if res.timed_out:
        return 124, hits, f"TIMEOUT after {container_timeout}s ({len(hits)} partial port(s))"
    if not res.ok:
        return 2, hits, res.error
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["naabu exited non-zero"]
        return res.returncode, hits, err[0]
    return 0, hits, None


def _parse_cli(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Frugal Docker-backed Naabu port scanner.")
    parser.add_argument("target_url", help="Target http:// or https:// URL.")
    parser.add_argument("--rate-limit", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=5)
    parser.add_argument("--max-duration", type=int, default=25)
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_cli()
    rc, hits, err = analyze(
        args.target_url,
        rate_limit=args.rate_limit,
        concurrency=args.concurrency,
        req_timeout_s=args.timeout,
        max_duration_s=args.max_duration,
    )
    print(f"Frugal Naabu Port Scanner [docker:{IMAGE}] (target={args.target_url})\n")
    emitted = 0
    for h in hits[:50]:
        if h["port"] in (80, 443):
            continue
        emitted += 1
        if h["sensitive"]:
            print(f"  ALERT: [naabu:high:exposed_service_port] Port {h['port']}/tcp open on {h['host']}")
        else:
            print(f"  ALERT: [naabu:info:open_port] Port {h['port']}/tcp open on {h['host']}")
    if emitted == 0 and not err:
        print("  (none)")
    if err:
        prefix = "TIMEOUT" if rc == 124 else "ERROR"
        print(f"  {prefix}: {err}", file=sys.stderr)
        sys.exit(rc or 1)
