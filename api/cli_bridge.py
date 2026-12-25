"""Runs `cli.main` subcommands as subprocesses and returns structured results.

Phase 1 deliberately shells out rather than importing `cli.main` in-process:
the CLI's command functions use module-level state and `sys.exit`-style
control flow in places, and a web server handling concurrent requests must
not share that state across requests. Subprocess isolation costs a process
spawn per call but guarantees each request gets the exact same code path,
exit code, and scope/integrity checks the CLI itself runs.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
# The installed `frugal` console script, not `python -m cli.main`: running
# cli.main as `__main__` while `cli/__init__.py` also imports it triggers
# "found in sys.modules before execution of 'cli.main'" and the command
# produces no stdout at all.
FRUGAL_BIN = str(Path(sys.executable).with_name("frugal"))

# Name prefix every sandbox container is given (see sandbox/runner.py);
# used by `kill_active_pass` to force-remove any still-running containers
# even though they live in a child process of the tracked CLI subprocess,
# not in the API server's own process.
SANDBOX_CONTAINER_PREFIX = "frugal-sbx-"


class CliError(RuntimeError):
    def __init__(self, returncode: int, stdout: str, stderr: str):
        super().__init__(stderr.strip() or stdout.strip() or f"exit code {returncode}")
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class CliKilled(RuntimeError):
    """Raised when the tracked CLI subprocess was stopped via kill_active_pass()."""


# Multi-slot registry keyed by `slot_key` (typically the normalized target URL)
# so concurrent multi-system hunts can track and kill individual target passes
# independently, while `kill_active_pass()` with no key stops everything.
_active_lock = threading.Lock()
_active_procs: dict[str, subprocess.Popen] = {}


def is_pass_running(slot_key: str | None = None) -> bool:
    """Return True if a killable `probe once` subprocess is active (globally or for `slot_key`)."""
    with _active_lock:
        if slot_key is not None:
            proc = _active_procs.get(slot_key)
            return proc is not None and proc.poll() is None
        return any(proc.poll() is None for proc in _active_procs.values())


def _sweep_sandbox_containers() -> int:
    """`docker rm -f` every live `frugal-sbx-*` container; returns how many."""
    try:
        listed = subprocess.run(
            ["docker", "ps", "-q", "--filter", f"name={SANDBOX_CONTAINER_PREFIX}"],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 0
    ids = [cid for cid in listed.stdout.split() if cid]
    if not ids:
        return 0
    try:
        subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return len(ids)


def _terminate_proc_group(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass


def kill_active_pass(slot_key: str | None = None) -> dict:
    """Stop in-flight `probe once` subprocess(es).

    When `slot_key` is provided, only that target's process group is signaled
    so other concurrent hunts keep running undisturbed. When `slot_key` is
    `None`, all active process groups are stopped and any lingering
    `frugal-sbx-*` containers are swept.
    """
    with _active_lock:
        if slot_key is not None:
            proc = _active_procs.get(slot_key)
            targets = [proc] if proc is not None else []
        else:
            targets = list(_active_procs.values())

    live = [p for p in targets if p.poll() is None]
    for proc in live:
        _terminate_proc_group(proc)

    containers_removed = _sweep_sandbox_containers() if slot_key is None else 0
    return {
        "ok": True,
        "was_running": bool(live),
        "stopped_count": len(live),
        "containers_removed": containers_removed,
    }


def run_cli_killable(
    args: list[str],
    *,
    timeout: float = 120.0,
    tolerate_nonzero: bool = False,
    slot_key: str = "default",
) -> Any:
    """Like `run_cli`, but tracks the subprocess under `slot_key` so
    `kill_active_pass(slot_key)` (or global `kill_active_pass()`) can stop it
    mid-flight.

    Raises `CliKilled` if the process was stopped via `kill_active_pass()`
    rather than finishing on its own, so the caller can report a clean
    "killed" outcome instead of a confusing nonzero-exit error.
    """
    full_args = list(args)
    if "--json" not in full_args:
        full_args.append("--json")

    proc = subprocess.Popen(
        [FRUGAL_BIN, *full_args],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,  # own process group, so a kill can take the whole tree
    )
    with _active_lock:
        _active_procs[slot_key] = proc

    killed = False
    try:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            raise CliError(124, stdout, stderr or f"timed out after {timeout}s")
    finally:
        with _active_lock:
            if _active_procs.get(slot_key) is proc:
                _active_procs.pop(slot_key, None)

    # A negative returncode means the process group was signaled (our kill switch).
    if proc.returncode is not None and proc.returncode < 0:
        killed = True

    if killed:
        raise CliKilled("Pass stopped via kill switch.")
    if proc.returncode != 0 and not (tolerate_nonzero and stdout.strip()):
        raise CliError(proc.returncode, stdout, stderr)

    stdout = stdout.strip()
    if not stdout:
        return {"stdout": "", "stderr": stderr}
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        return {"stdout": stdout, "stderr": stderr}


def run_cli(
    args: list[str],
    *,
    json_output: bool = True,
    timeout: float = 120.0,
    tolerate_nonzero: bool = False,
) -> Any:
    """Run `python -m cli.main <args>` and return parsed stdout.

    Appends `--json` when `json_output` is True and the caller didn't
    already include a `--json`/`--curses`/etc flag, since nearly every
    read-oriented subcommand supports it.

    `tolerate_nonzero`: a handful of subcommands (`verify`, `igm eval`,
    `upgrades --eval`) use the exit code to encode a legitimate outcome —
    "still open", "rejected" — not a execution failure, so a 422 there
    would be wrong. Pass True for those and let the caller read `ok`/
    `verdict`/`passed` out of the JSON body instead.
    """
    full_args = list(args)
    if json_output and "--json" not in full_args:
        full_args.append("--json")

    proc = subprocess.run(
        [FRUGAL_BIN, *full_args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0 and not (tolerate_nonzero and proc.stdout.strip()):
        raise CliError(proc.returncode, proc.stdout, proc.stderr)

    if not json_output:
        return {"stdout": proc.stdout, "stderr": proc.stderr}

    stdout = proc.stdout.strip()
    if not stdout:
        return {"stdout": "", "stderr": proc.stderr}
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        # Some subcommands print human-readable text even with --json
        # (e.g. status banners); surface it raw rather than fail the call.
        return {"stdout": proc.stdout, "stderr": proc.stderr}
