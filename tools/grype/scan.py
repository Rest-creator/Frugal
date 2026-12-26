#!/usr/bin/env python3
"""Frugal Docker-backed Grype dependency / package CVE scanner wrapper.

Runs `anchore/grype:latest` against a read-only mounted target directory,
reading its vulnerability DB from a persistent Docker volume
(`frugal-grype-cache`) so the scan runs fully offline (`--network=none`). The DB
is bootstrapped once by an operator with `tools/grype/update_db.py` (which needs
the network); after that every scan is offline, exactly like the Trivy cache and
the Nuclei templates volume.

Grype is a deliberate *second opinion* alongside Trivy: a different matcher and a
different vulnerability database, so a dependency CVE one tool misses the other
often catches.

Usage: scan.py <file-or-dir-path>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402

IMAGE = "anchore/grype:latest"
CACHE_VOLUME = ("frugal-grype-cache", "/cache")
# Root inside the sandbox drops all caps, so it cannot read 0600 lockfiles. Add
# back only the read-only override; the mount is read-only and the network is off.
CAP_ADD = ("DAC_READ_SEARCH",)
# Offline contract: read the cached DB, never phone home to update it.
ENV = {
    "GRYPE_DB_CACHE_DIR": "/cache",
    "GRYPE_DB_AUTO_UPDATE": "false",
    "GRYPE_DB_VALIDATE_AGE": "false",
    "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    "HOME": "/tmp",
}
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NEGLIGIBLE": 0, "UNKNOWN": 0}
MIN_SEVERITY = "MEDIUM"


def parse_grype_json(raw_json: str) -> list[dict]:
    raw_json = raw_json.strip()
    if not raw_json:
        return []
    # grype prints progress to stderr but the JSON doc to stdout; be tolerant of
    # a leading non-JSON banner if streams ever interleave.
    brace = raw_json.find("{")
    if brace > 0:
        raw_json = raw_json[brace:]
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []

    floor = _SEV_RANK.get(MIN_SEVERITY, 2)
    findings: list[dict] = []
    for m in data.get("matches") or []:
        vuln = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        sev = str(vuln.get("severity") or "UNKNOWN").upper()
        if _SEV_RANK.get(sev, 0) < floor:
            continue
        vid = vuln.get("id") or "CVE-UNKNOWN"
        name = art.get("name") or "pkg"
        ver = art.get("version") or "?"
        locs = art.get("locations") or []
        where = str((locs[0] or {}).get("path") or art.get("type") or "") if locs else str(art.get("type") or "")
        fix_versions = ((vuln.get("fix") or {}).get("versions")) or []
        fix = ",".join(str(f) for f in fix_versions) if fix_versions else "unfixed"
        findings.append({
            "kind": "vuln",
            "severity": sev,
            "id": vid,
            "target": where or name,
            "detail": f"{name}@{ver} (fix: {fix})",
        })
    return findings


def analyze(target_path: str) -> tuple[int, list[dict], str | None]:
    target = Path(target_path).expanduser().resolve()
    container_source = f"dir:/target/{target.name}" if target.is_file() else "dir:/target"

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    res = docker_runner.run_docker_tool(
        IMAGE,
        [container_source, "-o", "json", "-q"],
        mount_path=target,
        cache_volume=CACHE_VOLUME,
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
        tail = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["grype exited non-zero"]
        hint = tail[0]
        if "no such file" in hint.lower() or "database" in hint.lower() or "no db" in hint.lower():
            hint += " — bootstrap the DB with `python tools/grype/update_db.py`"
        return res.returncode, [], hint
    return 0, parse_grype_json(res.stdout), None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path>")
        sys.exit(1)

    target_arg = sys.argv[1]
    rc, hits, err = analyze(target_arg)
    print(f"Frugal Grype Scanner [docker:{IMAGE}] (target={target_arg})\n")
    if err:
        print(f"  ERROR: {err}", file=sys.stderr)
        sys.exit(rc or 1)
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [grype:{h['kind']}:{h['severity']}:{h['id']}] {h['target']} — {h['detail']}")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
