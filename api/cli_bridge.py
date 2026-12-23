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
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
# The installed `frugal` console script, not `python -m cli.main`: running
# cli.main as `__main__` while `cli/__init__.py` also imports it triggers
# "found in sys.modules before execution of 'cli.main'" and the command
# produces no stdout at all.
FRUGAL_BIN = str(Path(sys.executable).with_name("frugal"))


class CliError(RuntimeError):
    def __init__(self, returncode: int, stdout: str, stderr: str):
        super().__init__(stderr.strip() or stdout.strip() or f"exit code {returncode}")
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def run_cli(args: list[str], *, json_output: bool = True, timeout: float = 120.0) -> Any:
    """Run `python -m cli.main <args>` and return parsed stdout.

    Appends `--json` when `json_output` is True and the caller didn't
    already include a `--json`/`--curses`/etc flag, since nearly every
    read-oriented subcommand supports it.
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
    if proc.returncode != 0:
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
