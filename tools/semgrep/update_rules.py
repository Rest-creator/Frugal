#!/usr/bin/env python3
"""Operator-run bootstrapper for Semgrep's offline ruleset.

Semgrep's `p/security-audit` config lives in the semgrep registry and is normally
fetched over the network at scan time. Frugal's codebase scans run under
`--network=none` (a path target authorizes no network), so that fetch is — and
should be — blocked by the scope gate. This step downloads the resolved ruleset
once (an operator action, with the network) into the persistent
`frugal-semgrep-rules` volume; scans then mount it read-only and run fully
offline, exactly like `nuclei/update_templates.py` and `grype/update_db.py`.

    python tools/semgrep/update_rules.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys

IMAGE = "semgrep/semgrep:latest"
RULES_VOLUME = "frugal-semgrep-rules"
RULES_FILE = "/rules/security-audit.yaml"
RULESET_URL = "https://semgrep.dev/c/p/security-audit"
MIN_RULES = 200  # the combined security-audit config is thousands of rules


def _docker() -> str:
    docker = shutil.which("docker")
    if not docker:
        print("ERROR: docker CLI not found on PATH", file=sys.stderr)
        sys.exit(2)
    return docker


def update_rules() -> int:
    docker = _docker()
    if subprocess.run([docker, "image", "inspect", IMAGE], capture_output=True).returncode != 0:
        print(f"ERROR: {IMAGE} not pulled. Run `docker pull {IMAGE}` first.", file=sys.stderr)
        return 3

    # Fetch + verify inside the semgrep container (it has python); write to the volume.
    script = (
        "python -c \""
        "import urllib.request;"
        f"urllib.request.urlretrieve('{RULESET_URL}', '{RULES_FILE}')\" && "
        f"grep -c '^- id:' {RULES_FILE}"
    )
    proc = subprocess.run(
        [docker, "run", "--rm", "-v", f"{RULES_VOLUME}:/rules", "--entrypoint", "sh", IMAGE, "-c", script],
        capture_output=True, text=True, timeout=300,
    )
    sys.stdout.write(proc.stdout)
    if proc.returncode != 0:
        print(f"ERROR: ruleset fetch failed: {(proc.stderr or '').strip()[:200]}", file=sys.stderr)
        return 1
    try:
        n_rules = int((proc.stdout.strip().splitlines() or ["0"])[-1])
    except ValueError:
        n_rules = 0
    if n_rules < MIN_RULES:
        print(f"ERROR: only {n_rules} rules fetched (expected >= {MIN_RULES}); not trusting it.", file=sys.stderr)
        return 1
    print(f"[semgrep-rules] OK — {n_rules} rules cached offline in volume '{RULES_VOLUME}'.")
    return 0


if __name__ == "__main__":
    sys.exit(update_rules())
