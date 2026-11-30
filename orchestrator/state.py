"""Orchestrator job state (V2 — Sprint 2).

A JSON file stands in for the Postgres-backed job table described in
ARCHITECTURE.md §6.

One job per Finding, moving through:
  new -> igm_done -> awaiting_approval -> deployed
  (or -> retry_igm on IEM rejection while attempts < max_attempts,
   else -> rejected once retries are exhausted)
"""
from __future__ import annotations

import json
from pathlib import Path

STATE_PATH = Path(__file__).resolve().parent / "state.json"


def load(state_path: Path = STATE_PATH) -> dict:
    if not state_path.exists():
        return {"jobs": {}}
    return json.loads(state_path.read_text())


def save(state: dict, state_path: Path = STATE_PATH) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2) + "\n")


def get_job(state: dict, finding_id: str) -> dict:
    job = state["jobs"].setdefault(
        finding_id,
        {
            "finding_id": finding_id,
            "status": "new",
            "attempts": 0,
            "last_verdict_path": None,
        },
    )
    job.setdefault("attempts", 0)
    job.setdefault("last_verdict_path", None)
    return job


def set_job(state: dict, finding_id: str, **fields) -> dict:
    job = get_job(state, finding_id)
    job.update(fields)
    state["jobs"][finding_id] = job
    return job
