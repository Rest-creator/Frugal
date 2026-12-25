#!/usr/bin/env python3
"""Frugal Docker-backed testssl.sh TLS / Crypto Auditor wrapper."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402
import scope  # noqa: E402

IMAGE = "drwetter/testssl.sh:latest"
REPORTABLE_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "WARN"}


def parse_testssl_json(raw_text: str) -> list[dict]:
    """Parse testssl.sh JSON output (list or `scanResult` wrapper)."""
    try:
        doc = json.loads(raw_text)
    except json.JSONDecodeError:
        return []

    entries: list[dict] = []
    if isinstance(doc, list):
        entries = [e for e in doc if isinstance(e, dict)]
    elif isinstance(doc, dict):
        scan_res = doc.get("scanResult")
        if isinstance(scan_res, list):
            for group in scan_res:
                if not isinstance(group, dict):
                    continue
                for val in group.values():
                    if isinstance(val, list):
                        entries.extend(e for e in val if isinstance(e, dict))

    findings: list[dict] = []
    for entry in entries:
        sev = str(entry.get("severity") or "").upper()
        if sev not in REPORTABLE_SEVERITIES:
            continue
        fid = str(entry.get("id") or "tls_check").strip()
        finding = str(entry.get("finding") or "").strip()
        if not finding:
            continue
        findings.append({
            "id": fid,
            "severity": sev.lower(),
            "finding": finding,
        })
    return findings


def analyze(
    target_url: str,
    scope_policy: dict | None = None,
    *,
    max_duration_s: int = 45,
) -> tuple[int, list[dict], str | None]:
    if not target_url.startswith(("http://", "https://")):
        return 2, [], f"testssl requires an http:// or https:// URL (got: {target_url})"

    allowed, reason = scope.validate_target(target_url, policy=scope_policy)
    if not allowed:
        return 2, [], f"SCOPE BLOCKED: {reason}"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    container_timeout = max(15, min(int(max_duration_s), 90))
    uid_gid = f"{os.getuid()}:{os.getgid()}"
    with tempfile.TemporaryDirectory(prefix="frugal-testssl-") as tmp:
        out_dir = Path(tmp)
        report_file = out_dir / "report.json"
        res = docker_runner.run_docker_tool(
            IMAGE,
            ["--quiet", "--fast", "--warnings", "off", "--jsonfile", "/out/report.json", target_url],
            mounts=[(out_dir, "/out", False)],
            user=uid_gid,
            network_mode="bridge",
            target=target_url,
            scope_policy=scope_policy,
            timeout=container_timeout,
            on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True),
        )
        raw_report = report_file.read_text(encoding="utf-8", errors="replace") if report_file.exists() else ""
        hits = parse_testssl_json(raw_report)
        if res.timed_out:
            return 124, hits, f"TIMEOUT after {container_timeout}s ({len(hits)} partial finding(s))"
        if not res.ok:
            return 2, hits, res.error
        if res.returncode != 0 and not hits:
            err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["testssl exited non-zero"]
            return res.returncode, hits, err[0]
        return 0, hits, None


def _parse_cli(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Frugal Docker-backed testssl.sh TLS auditor.")
    parser.add_argument("target_url", help="Target http:// or https:// URL.")
    parser.add_argument("--rate-limit", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=5)
    parser.add_argument("--max-duration", type=int, default=45)
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_cli()
    rc, hits, err = analyze(args.target_url, max_duration_s=args.max_duration)
    print(f"Frugal testssl.sh TLS Auditor [docker:{IMAGE}] (target={args.target_url})\n")
    for h in hits[:50]:
        print(f"  ALERT: [testssl:{h['severity']}:{h['id']}] {h['finding']} ({args.target_url})")
    if not hits and not err:
        print("  (none)")
    if err:
        prefix = "TIMEOUT" if rc == 124 else "ERROR"
        print(f"  {prefix}: {err}", file=sys.stderr)
        sys.exit(rc or 1)
