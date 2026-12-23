"""WebSocket event stream: tails `incidents.jsonl` so the web UI gets live
findings without polling. Read-only — this module never writes the ledger."""
from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

import config

router = APIRouter()

POLL_SECONDS = 1.0


@router.websocket("/api/events")
async def stream_events(ws: WebSocket):
    await ws.accept()
    ledger = config.INCIDENTS_LEDGER_FILE
    last_size = ledger.stat().st_size if ledger.exists() else 0
    try:
        while True:
            await asyncio.sleep(POLL_SECONDS)
            if not ledger.exists():
                continue
            size = ledger.stat().st_size
            if size <= last_size:
                continue
            with ledger.open("r", encoding="utf-8") as fh:
                fh.seek(last_size)
                new_lines = fh.read()
            last_size = size
            for line in new_lines.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                await ws.send_json({"type": "incident", "data": record})
    except WebSocketDisconnect:
        return
