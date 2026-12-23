"""Frugal v2 API entrypoint.

Run locally (bind to loopback only — do not pass --host 0.0.0.0):
    uv run uvicorn api.main:app --reload --port 8787 --host 127.0.0.1

First run prints the generated API key's location (`api/auth.py`); the web
UI (or curl) must send it as `X-Frugal-Api-Key` on every route except
`/api/health`. CORS is restricted to localhost origins — a frontend served
from anywhere else is rejected by the browser.
"""
from __future__ import annotations

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .auth import TOKEN_FILE, require_api_key
from .events import router as events_router
from .forge import router as forge_router
from .scout import router as scout_router

app = FastAPI(
    title="Frugal API",
    description="Local-first backend trust boundary for Frugal Scout + Forge.",
    version="2.0.0-phase1",
)

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scout_router, dependencies=[Depends(require_api_key)])
app.include_router(forge_router, dependencies=[Depends(require_api_key)])
# events_router checks the key itself (query param, not header — see
# api/events.py) because browser WebSocket clients can't set a handshake header.
app.include_router(events_router)


@app.get("/api/health")
def health():
    return {"status": "ok"}


print(f"[frugal-api] operator key stored at {TOKEN_FILE} (send as X-Frugal-Api-Key header)")
