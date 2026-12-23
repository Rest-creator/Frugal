"""WebSocket event stream: tails `incidents.jsonl`, `probe_runs.jsonl`, and
`tool_events.jsonl` so the web UI gets live findings, probe-run history, and
per-tool progress during a running pass without polling the REST API.
Read-only — this module never writes any of these files."""
from __future__ import annotations

import asyncio
import json
import secrets
from pathlib import Path

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

import config
from .auth import API_TOKEN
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
    # Browser WebSocket clients can't set custom headers on the handshake,
    # so this route takes the key as a query param instead of the
    # X-Frugal-Api-Key header every other route uses (see api/auth.py).
    key = ws.query_params.get("key")
    if not key or not secrets.compare_digest(key, API_TOKEN):
        await ws.close(code=4401, reason="Missing or invalid API key.")
        return
    await ws.accept()
    incidents = _TailState(config.INCIDENTS_LEDGER_FILE)
    probe_runs = _TailState(PROBE_RUNS_FILE)
    tool_events = _TailState(config.TOOL_EVENTS_FILE)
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
            for line in tool_events.read_new_lines():
                try:
                    await ws.send_json({"type": "tool_event", "data": json.loads(line)})
                except json.JSONDecodeError:
                    continue
    except WebSocketDisconnect:
        return
