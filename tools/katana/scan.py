#!/usr/bin/env python3
"""Frugal Docker-backed Katana SPA & JS Bundle Web Crawler wrapper.

Runs `projectdiscovery/katana:latest` inside Frugal's hardened sandbox to
discover real API routes and hidden endpoints from HTML and JS bundles.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402
import scope  # noqa: E402

IMAGE = "projectdiscovery/katana:latest"
SENSITIVE_PATTERNS = (
    "/.env",
    "/.git",
    "/swagger",
    "/openapi",
    "/graphql",
    "/admin",
    "/actuator",
    "/debug",
    "/phpinfo",
)


def parse_katana_jsonl(raw_output: str) -> list[dict]:
    """Extract unique discovered URLs and flag high-signal sensitive endpoints."""
    seen: set[str] = set()
    results: list[dict] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line:
            continue
        url = ""
        status_code: int | None = None
        if line.startswith("{"):
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            req = item.get("request") if isinstance(item.get("request"), dict) else {}
            resp = item.get("response") if isinstance(item.get("response"), dict) else {}
            url = str(req.get("endpoint") or item.get("endpoint") or item.get("url") or "").strip()
            raw_sc = resp.get("status_code") if resp else item.get("status_code")
            if isinstance(raw_sc, int):
                status_code = raw_sc
        elif line.startswith(("http://", "https://")):
            url = line
        if not url or url in seen:
            continue
        seen.add(url)
        low = url.lower()
        sensitive = any(pat in low for pat in SENSITIVE_PATTERNS)
        results.append({
            "url": url,
            "status_code": status_code,
            "sensitive": sensitive,
        })
    return results


def build_katana_args(
    target_url: str,
    *,
    depth: int = 2,
    rate_limit: int = 2,
    concurrency: int = 2,
    req_timeout_s: int = 5,
) -> list[str]:
    return [
        "-u", target_url,
        "-jsonl",
        "-silent",
        "-jc",
        "-d", str(max(1, min(int(depth), 4))),
        "-rl", str(max(1, int(rate_limit))),
        "-c", str(max(1, int(concurrency))),
        "-timeout", str(max(2, min(int(req_timeout_s), 15))),
    ]


def analyze(
    target_url: str,
    scope_policy: dict | None = None,
    *,
    depth: int = 2,
    rate_limit: int = 2,
    concurrency: int = 2,
    req_timeout_s: int = 5,
    max_duration_s: int = 25,
) -> tuple[int, list[dict], str | None]:
    if not target_url.startswith(("http://", "https://")):
        return 2, [], f"katana requires an http:// or https:// URL (got: {target_url})"

    allowed, reason = scope.validate_target(target_url, policy=scope_policy)
    if not allowed:
        return 2, [], f"SCOPE BLOCKED: {reason}"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    tool_args = build_katana_args(
        target_url,
        depth=depth,
        rate_limit=rate_limit,
        concurrency=concurrency,
        req_timeout_s=req_timeout_s,
    )
    container_timeout = max(10, min(int(max_duration_s), 45))
    res = docker_runner.run_docker_tool(
        IMAGE,
        tool_args,
        network_mode="bridge",
        target=target_url,
        scope_policy=scope_policy,
        timeout=container_timeout,
        on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True),
    )
    hits = parse_katana_jsonl(res.stdout)
    if res.timed_out:
        return 124, hits, f"TIMEOUT after {container_timeout}s ({len(hits)} partial surface(s))"
    if not res.ok:
        return 2, hits, res.error
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["katana exited non-zero"]
        return res.returncode, hits, err[0]
    return 0, hits, None


def _parse_cli(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Frugal Docker-backed Katana web crawler.")
    parser.add_argument("target_url", help="Target http:// or https:// URL.")
    parser.add_argument("--depth", type=int, default=2)
    parser.add_argument("--rate-limit", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=5)
    parser.add_argument("--max-duration", type=int, default=25)
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_cli()
    rc, hits, err = analyze(
        args.target_url,
        depth=args.depth,
        rate_limit=args.rate_limit,
        concurrency=args.concurrency,
        req_timeout_s=args.timeout,
        max_duration_s=args.max_duration,
    )
    print(f"Frugal Katana Web Crawler [docker:{IMAGE}] (target={args.target_url})\n")
    for h in hits[:50]:
        print(f"  SURFACE: {h['url']}")
        if h["sensitive"]:
            print(f"  ALERT: [katana:medium:sensitive_endpoint] Discovered sensitive endpoint ({h['url']})")
    if not hits and not err:
        print("  (none)")
    if err:
        prefix = "TIMEOUT" if rc == 124 else "ERROR"
        print(f"  {prefix}: {err}", file=sys.stderr)
        sys.exit(rc or 1)
