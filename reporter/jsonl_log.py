"""Size-based JSONL log rotation & bounded tail readers (stdlib-only).

Shared by `cli/commands_probe.py` (`tool_events.jsonl`), `api/scout.py`
(`probe_runs.jsonl`), and `ai/hypotheses.py` so busy runs never grow event
logs without bound or force HTTP endpoints to read whole multi-GB files into
memory. Cross-process safety uses `fcntl.flock` on a sibling `.lock` file
alongside an in-process thread lock.
"""
from __future__ import annotations

import fcntl
import json
import os
import threading
from pathlib import Path
from typing import Callable

_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


def _thread_lock_for(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[key] = lock
        return lock


def _rotate_backups(path: Path, backup_count: int) -> None:
    keep = max(1, int(backup_count))
    # Shift older backups up: .(keep-1) -> .keep, ..., .1 -> .2, base -> .1
    oldest = path.with_name(f"{path.name}.{keep}")
    if oldest.exists():
        try:
            oldest.unlink()
        except OSError:
            pass
    for idx in range(keep - 1, 0, -1):
        src = path.with_name(f"{path.name}.{idx}")
        dst = path.with_name(f"{path.name}.{idx + 1}")
        if src.exists():
            os.replace(src, dst)
    if path.exists():
        os.replace(path, path.with_name(f"{path.name}.1"))


def append_jsonl_rotated(
    path: Path,
    record: dict,
    *,
    max_bytes: int,
    backup_count: int = 3,
) -> bool:
    """Append one JSON object line to `path`, rotating if size >= `max_bytes`.

    Returns `True` if a rotation occurred before this write, `False` otherwise.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(record) + "\n").encode("utf-8")
    lock_path = path.with_name(f"{path.name}.lock")
    tlock = _thread_lock_for(path)
    rotated = False
    with tlock:
        with lock_path.open("a+b") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                if max_bytes > 0 and path.exists():
                    try:
                        if path.stat().st_size >= max_bytes:
                            _rotate_backups(path, backup_count)
                            rotated = True
                    except OSError:
                        pass
                with path.open("ab") as fh:
                    fh.write(line)
                    fh.flush()
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
    return rotated


def _read_tail_records(
    path: Path,
    *,
    limit: int,
    predicate: Callable[[dict], bool] | None,
    max_read_bytes: int,
) -> list[dict]:
    if not path.exists() or limit <= 0:
        return []
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            start = max(0, size - max(1024, max_read_bytes))
            if start > 0:
                fh.seek(start)
            raw = fh.read()
    except OSError:
        return []

    if start > 0:
        nl = raw.find(b"\n")
        raw = raw[nl + 1 :] if nl != -1 else b""

    records: list[dict] = []
    for raw_line in raw.splitlines():
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        if predicate is not None and not predicate(rec):
            continue
        records.append(rec)
    return records[-limit:]


def tail_jsonl(
    path: Path,
    *,
    limit: int = 500,
    predicate: Callable[[dict], bool] | None = None,
    max_read_bytes: int = 2 * 1024 * 1024,
) -> list[dict]:
    """Return up to the last `limit` matching JSON object lines from `path`.

    Reads at most `max_read_bytes` from the tail of the file so callers stay
    bounded in memory even if a log is right at its rotation threshold. When
    `predicate` is given and no matching line is found in `path`, also checks
    `path.1` so a just-rotated run remains queryable.
    """
    eff_limit = max(0, int(limit))
    if eff_limit == 0:
        return []
    records = _read_tail_records(
        path, limit=eff_limit, predicate=predicate, max_read_bytes=max_read_bytes
    )
    if predicate is not None and not records:
        backup = path.with_name(f"{path.name}.1")
        if backup.exists():
            records = _read_tail_records(
                backup, limit=eff_limit, predicate=predicate, max_read_bytes=max_read_bytes
            )
    return records
