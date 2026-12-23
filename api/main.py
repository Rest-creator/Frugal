"""Frugal v2 API entrypoint.

Run locally:
    uv run uvicorn api.main:app --reload --port 8787

This is a local-first server: it binds to 127.0.0.1 by default (see
`run.sh` / the README once the web UI lands) and has no auth of its own
yet — Phase 1 assumes a single-operator localhost deployment, same trust
model as running the CLI directly. Do not expose this port on a shared
or public network without adding authentication first.
"""
from __future__ import annotations

from fastapi import FastAPI

from .events import router as events_router
from .forge import router as forge_router
from .scout import router as scout_router

app = FastAPI(
    title="Frugal API",
    description="Local-first backend trust boundary for Frugal Scout + Forge.",
    version="2.0.0-phase1",
)

app.include_router(scout_router)
app.include_router(forge_router)
app.include_router(events_router)


@app.get("/api/health")
def health():
    return {"status": "ok"}
