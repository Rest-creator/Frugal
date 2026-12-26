#!/usr/bin/env python3
"""Operator-run bootstrapper for Grype's offline vulnerability DB.

Grype needs its vulnerability database present before it can scan. Scans run
under `--network=none`, so the DB cannot be fetched at scan time — it is
downloaded once, here, into the persistent `frugal-grype-cache` Docker volume,
exactly like `tools/nuclei/update_templates.py` seeds the templates volume.

This is an operator action (it needs the network); the sandboxed scan never
gets the network. Run it on first setup and whenever you want a fresh DB:

    python tools/grype/update_db.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import time

IMAGE = "anchore/grype:latest"
CACHE_VOLUME = "frugal-grype-cache"
ATTEMPTS = 3


def _docker() -> str:
    docker = shutil.which("docker")
    if not docker:
        print("ERROR: docker CLI not found on PATH", file=sys.stderr)
        sys.exit(2)
    return docker


def _image_present(docker: str) -> bool:
    return subprocess.run(
        [docker, "image", "inspect", IMAGE],
        capture_output=True, text=True,
    ).returncode == 0


def update_db() -> int:
    docker = _docker()
    if not _image_present(docker):
        print(f"ERROR: {IMAGE} not pulled. Run `docker pull {IMAGE}` first.", file=sys.stderr)
        return 3

    # `db update` needs the network; this operator step runs with bridge networking.
    # The grype image's entrypoint is already `/grype`, so pass the subcommand as
    # args — overriding the entrypoint to a bare `grype` is not on PATH (127).
    cmd = [
        docker, "run", "--rm",
        "-v", f"{CACHE_VOLUME}:/cache",
        "-e", "GRYPE_DB_CACHE_DIR=/cache",
        "-e", "GRYPE_DB_AUTO_UPDATE=true",
        IMAGE, "db", "update", "-v",
    ]
    last_err = ""
    for attempt in range(1, ATTEMPTS + 1):
        print(f"[grype-db] update attempt {attempt}/{ATTEMPTS} ...")
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        sys.stdout.write(proc.stdout)
        if proc.returncode == 0:
            break
        last_err = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or [""]
        print(f"[grype-db] attempt {attempt} failed: {last_err[0]}", file=sys.stderr)
        time.sleep(2 * attempt)
    else:
        print(f"ERROR: grype db update failed after {ATTEMPTS} attempts", file=sys.stderr)
        return 1

    # Verify the volume now holds a usable DB.
    check = subprocess.run(
        [
            docker, "run", "--rm",
            "-v", f"{CACHE_VOLUME}:/cache",
            "-e", "GRYPE_DB_CACHE_DIR=/cache",
            "-e", "GRYPE_DB_AUTO_UPDATE=false",
            IMAGE, "db", "status",
        ],
        capture_output=True, text=True, timeout=120,
    )
    sys.stdout.write(check.stdout)
    if check.returncode != 0:
        print(f"ERROR: DB status check failed: {(check.stderr or '').strip()[:200]}", file=sys.stderr)
        return 1
    print(f"[grype-db] OK — offline DB ready in volume '{CACHE_VOLUME}'.")
    return 0


if __name__ == "__main__":
    sys.exit(update_db())
