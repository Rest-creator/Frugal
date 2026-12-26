#!/usr/bin/env python3
"""Frugal Docker-backed Hadolint Dockerfile linter wrapper.

Hadolint lints Dockerfiles, not directories, so this wrapper enumerates every
Dockerfile under the read-only mounted target and lints them in one offline
`hadolint/hadolint:latest` invocation (`--network=none`). It flags root
containers, unpinned base images, `ADD` of remote URLs, secret-leaking `RUN`
steps, missing `--no-install-recommends`, and the rest of hadolint's rule set
plus its embedded ShellCheck pass.

Usage: scan.py <file-or-dir-path>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import docker_runner  # noqa: E402

IMAGE = "hadolint/hadolint:latest"
CAP_ADD = ("DAC_READ_SEARCH",)
ENV = {"HOME": "/tmp", "XDG_CONFIG_HOME": "/tmp"}
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "virtualenv", "site-packages",
    "dist", "build", ".next", "vendor", "__pycache__", ".terraform",
    ".dart_tool", "Pods", ".gradle", ".idea",
}
_LEVEL_SEV = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "LOW"}


def _is_dockerfile(name: str) -> bool:
    low = name.lower()
    return (
        low == "dockerfile"
        or low.startswith("dockerfile.")
        or low.endswith(".dockerfile")
        or low == "containerfile"
    )


def find_dockerfiles(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if _is_dockerfile(target.name) else []
    found: list[Path] = []
    for path in target.rglob("*"):
        if path.is_dir():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(target).parts):
            continue
        if _is_dockerfile(path.name):
            found.append(path)
    return found


def parse_hadolint_json(raw_json: str) -> list[dict]:
    raw_json = raw_json.strip()
    if not raw_json:
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    findings: list[dict] = []
    for item in data if isinstance(data, list) else []:
        level = str(item.get("level") or "warning").lower()
        code = item.get("code") or "DL"
        line = item.get("line") or 0
        fpath = str(item.get("file") or "")
        msg = str(item.get("message") or code)[:140]
        findings.append({
            "kind": "dockerfile",
            "severity": _LEVEL_SEV.get(level, "MEDIUM"),
            "id": code,
            "target": f"{fpath}:{line}",
            "detail": msg,
        })
    return findings


def analyze(target_path: str) -> tuple[int, list[dict], str | None]:
    target = Path(target_path).expanduser().resolve()

    img_ok, img_detail = docker_runner.image_available(IMAGE)
    if not img_ok:
        return 3, [], img_detail

    dockerfiles = find_dockerfiles(target)
    if not dockerfiles:
        return 0, [], None  # nothing to lint is a clean, valid result

    if target.is_file():
        container_paths = [f"/target/{target.name}"]
    else:
        container_paths = [f"/target/{p.relative_to(target).as_posix()}" for p in dockerfiles]

    res = docker_runner.run_docker_tool(
        IMAGE,
        # The hadolint image has no ENTRYPOINT, so the binary must lead the argv.
        ["hadolint", "--format", "json", "--no-fail", *container_paths],
        mount_path=target,
        cap_add=CAP_ADD,
        env=ENV,
        network_mode="none",
        timeout=120,
        on_line=lambda stream, line: (
            print(line, file=sys.stderr, flush=True) if stream == "stderr" else None
        ),
    )
    if not res.ok:
        return 2, [], res.error
    findings = parse_hadolint_json(res.stdout)
    if res.returncode != 0 and not findings:
        tail = (res.stderr or res.stdout).strip().splitlines()[-1:] or ["hadolint error"]
        return res.returncode, [], tail[0]
    return 0, findings, None


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path>")
        sys.exit(1)

    target_arg = sys.argv[1]
    rc, hits, err = analyze(target_arg)
    print(f"Frugal Hadolint Dockerfile Linter [docker:{IMAGE}] (target={target_arg})\n")
    if err:
        print(f"  ERROR: {err}", file=sys.stderr)
        sys.exit(rc or 1)
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [hadolint:{h['kind']}:{h['severity']}:{h['id']}] {h['target']} — {h['detail']}")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
