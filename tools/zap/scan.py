#!/usr/bin/env python3
"""Frugal Docker-backed OWASP ZAP Baseline Web Scanner wrapper."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402
import scope  # noqa: E402

IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
_RISK_MAP = {
    "3": "high",
    "2": "medium",
    "1": "low",
}


def parse_zap_json(raw_text: str) -> list[dict]:
    """Extract Low/Medium/High alerts from OWASP ZAP JSON report."""
    try:
        doc = json.loads(raw_text)
    except json.JSONDecodeError:
        return []
    if not isinstance(doc, dict):
        return []

    findings: list[dict] = []
    sites = doc.get("site")
    if not isinstance(sites, list):
        return findings

    for site in sites:
        if not isinstance(site, dict):
            continue
        alerts = site.get("alerts")
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            risk_code = str(alert.get("riskcode") or "0")
            sev = _RISK_MAP.get(risk_code)
            if not sev:
                continue
            plugin_id = str(alert.get("pluginid") or "zap").strip()
            name = str(alert.get("name") or alert.get("alert") or plugin_id).strip()
            try:
                count = int(alert.get("count") or 1)
            except (TypeError, ValueError):
                count = 1
            findings.append({
                "plugin_id": plugin_id,
                "name": name,
                "severity": sev,
                "count": count,
            })
    return findings


def analyze(
    target_url: str,
    scope_policy: dict | None = None,
    *,
    max_duration_s: int = 60,
) -> tuple[int, list[dict], str | None]:
    if not target_url.startswith(("http://", "https://")):
        return 2, [], f"zap requires an http:// or https:// URL (got: {target_url})"

    allowed, reason = scope.validate_target(target_url, policy=scope_policy)
    if not allowed:
        return 2, [], f"SCOPE BLOCKED: {reason}"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    container_timeout = max(25, min(int(max_duration_s), 120))
    with tempfile.TemporaryDirectory(prefix="frugal-zap-") as tmp:
        out_dir = Path(tmp)
        report_file = out_dir / "report.json"
        res = docker_runner.run_docker_tool(
            IMAGE,
            ["zap-baseline.py", "-t", target_url, "-J", "report.json", "-I", "-m", "1"],
            mounts=[(out_dir, "/zap/wrk", False)],
            network_mode="bridge",
            target=target_url,
            scope_policy=scope_policy,
            timeout=container_timeout,
            read_only_rootfs=False,
            on_line=lambda stream, line: print(line, file=(sys.stderr if stream == "stderr" else sys.stdout), flush=True),
        )
        raw_report = report_file.read_text(encoding="utf-8", errors="replace") if report_file.exists() else ""
        hits = parse_zap_json(raw_report)
        if res.timed_out:
            return 124, hits, f"TIMEOUT after {container_timeout}s ({len(hits)} partial alert(s))"
        if not res.ok:
            return 2, hits, res.error
        if res.returncode not in (0, 1, 2) and not hits:
            err = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["zap exited non-zero"]
            return res.returncode, hits, err[0]
        return 0, hits, None


def _parse_cli(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Frugal Docker-backed OWASP ZAP baseline scanner.")
    parser.add_argument("target_url", help="Target http:// or https:// URL.")
    parser.add_argument("--rate-limit", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=5)
    parser.add_argument("--max-duration", type=int, default=60)
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_cli()
    rc, hits, err = analyze(args.target_url, max_duration_s=args.max_duration)
    print(f"Frugal OWASP ZAP Baseline Scanner [docker:{IMAGE}] (target={args.target_url})\n")
    for h in hits[:50]:
        print(
            f"  ALERT: [zap:{h['severity']}:{h['plugin_id']}] "
            f"{h['name']} ({h['count']} instance(s)) ({args.target_url})"
        )
    if not hits and not err:
        print("  (none)")
    if err:
        prefix = "TIMEOUT" if rc == 124 else "ERROR"
        print(f"  {prefix}: {err}", file=sys.stderr)
        sys.exit(rc or 1)
