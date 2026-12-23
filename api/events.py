"""WebSocket event stream: tails `incidents.jsonl` and `probe_runs.jsonl` so
the web UI gets live findings and probe-run history without polling.
Read-only — this module never writes either file."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

import config
from .scout import PROBE_RUNS_FILE

router = APIRouter()

POLL_SECONDS = 1.0


class _TailState:
    def __init__(self, path: Path):
        self.path = path
        self.offset = path.stat().st_size if path.exists() else 0

    def read_new_lines(self) -> list[str]:
        if not self.path.exists():
            return []
        size = self.path.stat().st_size
        if size <= self.offset:
            return []
        with self.path.open("r", encoding="utf-8") as fh:
            fh.seek(self.offset)
            new_text = fh.read()
        self.offset = size
        return [ln.strip() for ln in new_text.splitlines() if ln.strip()]


@router.websocket("/api/events")
async def stream_events(ws: WebSocket):
    await ws.accept()
    incidents = _TailState(config.INCIDENTS_LEDGER_FILE)
    probe_runs = _TailState(PROBE_RUNS_FILE)
    try:
        while True:
            await asyncio.sleep(POLL_SECONDS)
            for line in incidents.read_new_lines():
                try:
                    await ws.send_json({"type": "incident", "data": json.loads(line)})
                except json.JSONDecodeError:
                    continue
            for line in probe_runs.read_new_lines():
                try:
                    await ws.send_json({"type": "probe_run", "data": json.loads(line)})
                except json.JSONDecodeError:
                    continue
    except WebSocketDisconnect:
        return
