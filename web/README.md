# Frugal Scout — web UI

Phase 2 of the v2 Scout/Forge pivot (see
`SOFTWARE-ENGINEER/reports/FRUGAL-2026-12-23-v2-scout-forge-web-ui-pivot.md`).
Vite + React + TypeScript + Tailwind v4, talking to the `api/` FastAPI
backend over the dev proxy.

## Run

```bash
# from the repo root, in one terminal
uv run uvicorn api.main:app --port 8787

# in another
cd web && npm install && npm run dev
```

Open http://localhost:5173 and paste the operator key printed by the API
server at startup (or found at `~/.config/frugal/api_token`).

## Views

- **Scope & target** — the fail-closed allowlist (`scope.json`) and rate limits.
- **Live cockpit** — circuit-breaker state, run a probe pass, pass history.
- **Evidence** — open findings grouped by target, plus the active arsenal.
- **Incidents** — the full ledger with status filters and a raw-evidence drawer.

Live findings and probe-run history stream in over the `/api/events`
WebSocket without polling.
