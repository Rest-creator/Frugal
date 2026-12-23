"""Frugal v2 API — thin FastAPI wrapper over the existing stdlib core.

This package is the backend trust boundary for the web UI: every route
shells out to the same `cli.main` entrypoint the CLI already uses (so
`scope.py` enforcement, the IEM integrity gate, and the human-approval
gate are exercised exactly as they are from the terminal — nothing here
re-implements or bypasses them), and nothing here writes `live.py` or an
approval record directly.
"""
