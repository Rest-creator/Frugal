"""Local-operator API key: closes the "no auth yet" Phase-1 gap.

Frugal's API has no user accounts — it's a single-operator, localhost-first
backend, same trust model as running the CLI directly. The only thing the
key defends against is another process or browser tab on the same machine
(or, if the port is ever exposed beyond localhost, the network) calling
mutating routes without the operator's say-so. It is not a substitute for
`scope.py`, the IEM integrity gate, or the human-approval gate — those stay
exactly as strict as they are from the terminal regardless of this key.

The key is generated once and stored at `FRUGAL_CONFIG_DIR/api_token`
(mode 0600). Set `FRUGAL_API_TOKEN` to override/pin it (e.g. for CI or to
share one key with a frontend's `.env`).
"""
from __future__ import annotations

import os
import secrets

from fastapi import Header, HTTPException

import config

TOKEN_FILE = config.FRUGAL_CONFIG_DIR / "api_token"


def _load_or_create_token() -> str:
    env_token = os.environ.get("FRUGAL_API_TOKEN")
    if env_token:
        return env_token

    if TOKEN_FILE.exists():
        token = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if token:
            return token

    token = secrets.token_urlsafe(32)
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    TOKEN_FILE.write_text(token + "\n", encoding="utf-8")
    TOKEN_FILE.chmod(0o600)
    return token


API_TOKEN = _load_or_create_token()


def require_api_key(x_frugal_api_key: str | None = Header(default=None)) -> None:
    if not x_frugal_api_key or not secrets.compare_digest(x_frugal_api_key, API_TOKEN):
        raise HTTPException(status_code=401, detail="Missing or invalid X-Frugal-Api-Key header.")
