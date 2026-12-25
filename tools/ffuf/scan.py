#!/usr/bin/env python3
"""Frugal Docker-backed FFUF Endpoint Fuzzer wrapper.

Runs `secsi/ffuf:latest` with automatic soft-404 calibration (`-ac`) and a
curated high-signal wordlist mounted read-only inside the container.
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

IMAGE = "secsi/ffuf:latest"
WORDLIST_PATH = Path(__file__).resolve().parent / "wordlist.txt"
HIGH_RISK_KEYWORDS = (".env", ".git", "backup", "config", "dump", ".sql", "actuator/env", "phpinfo")


def parse_ffuf_jsonl(raw_output: str) -> list[dict]:
    """Parse ffuf JSON/JSONL output lines (both `-json` streaming and full report)."""
    hits: list[dict] = []
    seen: set[str] = set()

    def _add(entry: dict) -> None:
        url = str(entry.get("url") or "").strip()
        if not url or url in seen:
            return
        seen.add(url)
        status = int(entry.get("status") or 0)
        length = int(entry.get("length") or 0)
        inp = entry.get("input") if isinstance(entry.get("input"), dict) else {}
        word = str(inp.get("FUZZ") or "")
        low = (url + " " + word).lower()
        sev = "high" if any(k in low for k in HIGH_RISK_KEYWORDS) else "medium"
        hits.append({
            "url": url,
            "status": status,
            "length": length,
            "word": word,
            "severity": sev,
        })

    stripped = raw_output.strip()
    if stripped.startswith("{") and '"results"' in stripped:
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict) and isinstance(doc.get("results"), list):
                for item in doc["results"]:
                    if isinstance(item, dict):
                        _add(item)
                return hits
        except json.JSONDecodeError:
            pass

    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and isinstance(item.get("results"), list):
            for sub in item["results"]:
                if isinstance(sub, dict):
                    _add(sub)
        elif isinstance(item, dict) and item.get("url"):
            _add(item)
    return hits


def build_ffuf_args(
    target_url: str,
    *,
    rate_limit: int = 2,
    concurrency: int = 2,
    req_timeout_s: int = 5,
    max_duration_s: int = 25,
) -> list[str]:
    base = target_url.rstrip("/")
    return [
        "-u", f"{base}/FUZZ",
        "-w", "/wordlist.txt",
        "-ac",
        "-s",
        "-json",
        "-rate", str(max(1, int(rate_limit))),
        "-t", str(max(1, min(int(concurrency), 10))),
        "-timeout", str(max(2, min(int(req_timeout_s), 15))),
        "-maxtime", str(max(5, min(int(max_duration_s), 45))),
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
        return 2, [], f"ffuf requires an http:// or https:// URL (got: {target_url})"

    allowed, reason = scope.validate_target(target_url, policy=scope_policy)
    if not allowed:
        return 2, [], f"SCOPE BLOCKED: {reason}"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    if not WORDLIST_PATH.is_file():
        return 2, [], f"ffuf wordlist missing: {WORDLIST_PATH}"

    container_timeout = max(10, min(int(max_duration_s), 45)) + 5
    res = docker_runner.run_docker_tool(
        IMAGE,
        build_ffuf_args(
            target_url,
            rate_limit=rate_limit,
            concurrency=concurrency,
            req_timeout_s=req_timeout_s,
            max_duration_s=max_duration_s,
        ),
        mounts=[(WORDLIST_PATH, "/wordlist.txt", True)],
        network_mode="bridge",
        target=target_url,
        scope_policy=scope_policy,
        timeout=container_timeout,
        on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True),
    )
    hits = parse_ffuf_jsonl(res.stdout)
    if res.timed_out:
        return 124, hits, f"TIMEOUT after {container_timeout}s ({len(hits)} partial hit(s))"
    if not res.ok:
        return 2, hits, res.error
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["ffuf exited non-zero"]
        return res.returncode, hits, err[0]
    return 0, hits, None


def _parse_cli(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Frugal Docker-backed FFUF endpoint fuzzer.")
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
    print(f"Frugal FFUF Endpoint Fuzzer [docker:{IMAGE}] (target={args.target_url})\n")
    for h in hits[:50]:
        print(f"  SURFACE: {h['url']}")
        if h["status"] in (200, 401, 403):
            print(
                f"  ALERT: [ffuf:{h['severity']}:discovered_endpoint] "
                f"HTTP {h['status']} {h['url']} (len={h['length']})"
            )
    if not hits and not err:
        print("  (none)")
    if err:
        prefix = "TIMEOUT" if rc == 124 else "ERROR"
        print(f"  {prefix}: {err}", file=sys.stderr)
        sys.exit(rc or 1)
