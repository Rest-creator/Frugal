#!/usr/bin/env python3
"""Install or update the official Nuclei templates used by `scan.py`.

Operator-run provisioning step, like `docker pull`: it downloads templates from
GitHub into the `frugal-nuclei-templates` volume and never contacts a scan target,
so the target scope check does not apply. Scans mount the volume read-only.

Usage: python tools/nuclei/update_templates.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
for _p in (str(ROOT), str(ROOT / "tools"), str(Path(__file__).resolve().parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import docker_runner  # noqa: E402
import scan  # noqa: E402

MIN_TEMPLATES = 1000
ATTEMPTS = 3  # nuclei uses a short fixed download timeout, so slow links need retries


def _run(args: list[str], *, network: str, timeout: int) -> subprocess.CompletedProcess[str]:
    cmd = docker_runner.build_docker_command(
        scan.IMAGE,
        args,
        cache_volume=(scan.CACHE_VOLUME[0], scan.VOLUME_DIR),
        env=scan.NUCLEI_ENV,
        network_mode=network,
        cpus="2",
        memory="2g",
        tmpfs_spec="/tmp:rw,noexec,nosuid,size=768m",
    )
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _build_shards(timeout: int = 120) -> int:
    """Split the template corpus into NUCLEI_SHARD_COUNT stride files in the volume.

    Each scan runs one shard (`scan.shard_templates_path`) so a continuous hunt
    sweeps the whole corpus across passes without raising per-pass request load.
    Striding (`NR % M`) spreads every category evenly across shards, so each pass
    still touches headers, CVEs, exposures and so on rather than one lump.
    """
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return -1
    script = (
        f"set -e; rm -rf {scan.SHARDS_DIR}; mkdir -p {scan.SHARDS_DIR}; "
        f"cd {scan.TEMPLATES_DIR}; "
        f"find . -name '*.yaml' | LC_ALL=C sort | "
        f"awk -v M={scan.SHARD_COUNT} -v T={scan.TEMPLATES_DIR} -v D={scan.SHARDS_DIR} "
        f"'{{ print T \"/\" substr($0,3) > sprintf(\"%s/%02d.txt\", D, NR % M) }}'; "
        f"wc -l {scan.SHARDS_DIR}/00.txt"
    )
    cmd = [
        docker_bin, "run", "--rm", "--network=none", "--entrypoint", "sh",
        "-v", f"{scan.CACHE_VOLUME[0]}:{scan.VOLUME_DIR}", scan.IMAGE, "-c", script,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        print(f"Shard build failed: {proc.stderr.strip()[-300:]}", file=sys.stderr)
        return -1
    try:
        return int(proc.stdout.strip().split()[0])
    except (ValueError, IndexError):
        return 0


def main() -> int:
    ok, detail = docker_runner.image_available(scan.IMAGE)
    if not ok:
        print(detail, file=sys.stderr)
        return 3
    count, update_log = 0, ""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            update = _run(["-v", "-update-templates", "-ud", scan.TEMPLATES_DIR], network="bridge", timeout=120)
            # Nuclei exits 0 even when the download fails, so count what is there.
            # Listing also builds the index that scans read.
            listing = _run(["-tl", "-duc", "-silent", "-t", scan.TEMPLATES_DIR], network="none", timeout=180)
        except subprocess.TimeoutExpired as exc:
            print(f"Attempt {attempt}/{ATTEMPTS}: timed out after {exc.timeout}s", file=sys.stderr)
            continue
        count = sum(1 for line in listing.stdout.splitlines() if line.strip().endswith(".yaml"))
        update_log = update.stderr
        if count >= MIN_TEMPLATES:
            break
        print(f"Attempt {attempt}/{ATTEMPTS}: only {count} templates found", file=sys.stderr)
    if count < MIN_TEMPLATES:
        print(f"Template install failed.\n{update_log.strip()[-600:]}", file=sys.stderr)
        return 1
    # An update can fail while older templates remain usable.
    if "failed to" in update_log:
        print(f"Warning: update did not complete, using existing templates.\n{update_log.strip()[-300:]}", file=sys.stderr)
    per_shard = _build_shards()
    if per_shard <= 0:
        print("Templates installed but shard files could not be built.", file=sys.stderr)
        return 1
    print(f"{count} nuclei templates ready, split into {scan.SHARD_COUNT} shards (~{per_shard}/shard).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
