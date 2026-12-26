#!/usr/bin/env python3
"""Frugal Docker-backed Nuclei Live Web Vulnerability & Misconfig Scanner wrapper.

Runs `projectdiscovery/nuclei:latest` against a target URL (HTTP/HTTPS)
with strict angle-aware rate limits, request timeouts, scoped tags, and
graceful partial-finding capture on timeout (exit code 124).

Usage:
  scan.py <http-or-https-url> [--angle-name baseline-fast] [--tags headers,cors,ssl]
          [--severity low,medium,high,critical] [--rate-limit 2] [--concurrency 2]
          [--timeout 5] [--retries 1] [--max-duration 25]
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
import config  # noqa: E402
import docker_runner  # noqa: E402
import scope  # noqa: E402

IMAGE = "projectdiscovery/nuclei:latest"
VOLUME_DIR = "/root/nuclei-templates"
TEMPLATES_DIR = f"{VOLUME_DIR}/templates"
# Populated by `tools/nuclei/update_templates.py`; scans only ever read it.
CACHE_VOLUME = ("frugal-nuclei-templates", f"{VOLUME_DIR}:ro")
# The sandbox rootfs is read-only, so nuclei's config goes to the /tmp tmpfs. The
# template index is read from the volume: rebuilding it takes most of a scan's time budget.
NUCLEI_ENV = {"XDG_CONFIG_HOME": "/tmp/.config", "XDG_CACHE_HOME": f"{VOLUME_DIR}/cache"}
UPDATE_HINT = "run: python tools/nuclei/update_templates.py"
SHARD_COUNT = config.NUCLEI_SHARD_COUNT
SHARDS_DIR = f"{VOLUME_DIR}/shards/of-{SHARD_COUNT}"


def shard_templates_path(shard_index: int | None) -> str:
    """Return the `-t` target: one shard file per pass, or the whole tree."""
    if shard_index is None:
        return TEMPLATES_DIR
    return f"{SHARDS_DIR}/{int(shard_index) % SHARD_COUNT:02d}.txt"

# Arsenal profiles use template *directory* names; nuclei filters on singular tags.
TAG_ALIASES = {
    "exposures": "exposure",
    "panels": "panel",
    "tokens": "token",
    "cves": "cve",
    "default-logins": "default-login",
}
# Keep sweeps non-destructive even without nuclei's own ignore file.
EXCLUDED_TAGS = ("dos", "fuzz", "bruteforce", "intrusive")

FAST_ANGLE_TAGS = ("headers", "cors", "ssl")
DEFAULT_TAGS = ("headers", "cors", "ssl", "misconfig")
DEFAULT_SEVERITY = ("low", "medium", "high", "critical")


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


def build_nuclei_args(
    target_url: str,
    *,
    angle_name: str = "baseline-fast",
    tags: list[str] | tuple[str, ...] | None = None,
    severity: list[str] | tuple[str, ...] | None = None,
    rate_limit: int = 2,
    concurrency: int = 2,
    req_timeout_s: int = 5,
    retries: int = 1,
    shard_index: int | None = None,
) -> list[str]:
    """Assemble tightly bounded Nuclei CLI arguments tailored to the active angle."""
    is_fast = "fast" in (angle_name or "").lower()
    tags = [TAG_ALIASES.get(t, t) for t in tags or ()]
    if is_fast:
        chosen_tags = [t for t in (tags or FAST_ANGLE_TAGS) if t != "exposure"] or list(FAST_ANGLE_TAGS)
        eff_timeout = min(req_timeout_s, 5)
        eff_retries = min(retries, 1)
    else:
        chosen_tags = list(tags or DEFAULT_TAGS)
        eff_timeout = min(req_timeout_s, 8)
        eff_retries = min(retries, 1)

    chosen_sev = list(severity or DEFAULT_SEVERITY)
    eff_rl = max(1, int(rate_limit))
    eff_conc = max(1, int(concurrency))

    return [
        "-u",
        target_url,
        "-jsonl",
        "-silent",
        "-duc",
        "-no-interactsh",
        "-t",
        shard_templates_path(shard_index),
        "-etags",
        ",".join(EXCLUDED_TAGS),
        "-severity",
        ",".join(chosen_sev),
        "-tags",
        ",".join(chosen_tags),
        "-timeout",
        str(eff_timeout),
        "-retries",
        str(eff_retries),
        "-rate-limit",
        str(eff_rl),
        "-c",
        str(eff_conc),
        "-mhe",
        "5",
    ]


def analyze(
    target_url: str,
    scope_policy: dict | None = None,
    *,
    angle_name: str = "baseline-fast",
    tags: list[str] | tuple[str, ...] | None = None,
    severity: list[str] | tuple[str, ...] | None = None,
    rate_limit: int = 2,
    concurrency: int = 2,
    req_timeout_s: int = 5,
    retries: int = 1,
    max_duration_s: int = 25,
    shard_index: int | None = None,
) -> tuple[int, list[dict], str | None]:
    if not target_url.startswith(("http://", "https://")):
        return 2, [], f"nuclei requires an http:// or https:// URL (got: {target_url})"

    allowed, reason = scope.validate_target(target_url, policy=scope_policy)
    if not allowed:
        return 2, [], f"SCOPE BLOCKED: {reason}"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    tool_args = build_nuclei_args(
        target_url,
        angle_name=angle_name,
        tags=tags,
        severity=severity,
        rate_limit=rate_limit,
        concurrency=concurrency,
        req_timeout_s=req_timeout_s,
        retries=retries,
        shard_index=shard_index,
    )
    container_timeout = max(10, min(int(max_duration_s), 45))

    res = docker_runner.run_docker_tool(
        IMAGE,
        tool_args,
        cache_volume=CACHE_VOLUME,
        env=NUCLEI_ENV,
        network_mode="bridge",
        target=target_url,
        scope_policy=scope_policy,
        timeout=container_timeout,
        on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True)
    )
    partial_hits = parse_nuclei_jsonl(res.stdout)
    if res.timed_out:
        stderr_hint = " ".join((res.stderr or "").strip().splitlines()[-1:])[:160]
        detail = f"TIMEOUT after {container_timeout}s ({len(partial_hits)} partial finding(s))"
        if stderr_hint:
            detail += f": {stderr_hint}"
        return 124, partial_hits, detail
    if not res.ok:
        return 2, partial_hits, res.error
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["nuclei exited non-zero"]
        if "no templates" in (res.stderr or "").lower() or "could not find template" in (res.stderr or "").lower():
            return 2, partial_hits, f"nuclei templates are not installed — {UPDATE_HINT}"
        return res.returncode, partial_hits, err[0]

    return 0, partial_hits, None


def _parse_cli(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Frugal Docker-backed Nuclei web scanner.")
    parser.add_argument("target_url", help="Target http:// or https:// URL.")
    parser.add_argument("--angle-name", default="baseline-fast")
    parser.add_argument("--tags", default="")
    parser.add_argument("--severity", default="")
    parser.add_argument("--rate-limit", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=5)
    parser.add_argument("--retries", type=int, default=1)
    parser.add_argument("--max-duration", type=int, default=25)
    parser.add_argument("--shard-index", type=int, default=None,
                        help="Run only shard N of the template corpus (covers everything across passes).")
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_cli()
    tags_list = [t.strip() for t in args.tags.split(",") if t.strip()] or None
    sev_list = [s.strip() for s in args.severity.split(",") if s.strip()] or None

    rc, hits, err = analyze(
        args.target_url,
        angle_name=args.angle_name,
        tags=tags_list,
        severity=sev_list,
        rate_limit=args.rate_limit,
        concurrency=args.concurrency,
        req_timeout_s=args.timeout,
        retries=args.retries,
        max_duration_s=args.max_duration,
        shard_index=args.shard_index,
    )
    print(f"Frugal Nuclei Web Scanner [docker:{IMAGE}] (target={args.target_url})\n")
    # Always flush any partial findings captured before timeout or non-zero exit
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [nuclei:{h['severity']}:{h['template_id']}] {h['name']} ({h['matched_at']})")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    elif not err:
        print("  (none)")

    if err:
        prefix = "TIMEOUT" if rc == 124 else "ERROR"
        print(f"  {prefix}: {err}", file=sys.stderr)
        sys.exit(rc or 1)
