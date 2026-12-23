"""Forge routes: the IGM -> IEM -> human-approval -> deploy pipeline.

This module never writes an approval record or `live.py` itself — every
mutating route is a direct pass-through to the CLI commands that already
enforce those gates (`approve`, `deploy`, `rollback`), so the backend adds
no new authority beyond what a human at the terminal already has.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from .cli_bridge import CliError, run_cli

router = APIRouter(prefix="/api/forge", tags=["forge"])


def _call(args: list[str]):
    try:
        return run_cli(args)
    except CliError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/upgrades")
def list_upgrades():
    return _call(["upgrades"])


@router.post("/upgrades/eval")
def eval_upgrade(request_id: str | None = None, deterministic: bool = False, provider: str = "auto"):
    args = ["upgrades", "--eval", request_id or ""]
    if deterministic:
        args.append("--deterministic")
    args += ["--provider", provider]
    return _call(args)


@router.post("/approve/{verdict_id}")
def approve(verdict_id: str, by: str, notes: str = ""):
    """Records human approval. `by` must be supplied by the authenticated
    operator — this route never infers or defaults an approver identity."""
    return _call(["approve", verdict_id, "--by", by, "--notes", notes])


@router.post("/deploy/{verdict_id}")
def deploy(verdict_id: str, no_reprobe: bool = False):
    args = ["deploy", verdict_id]
    if no_reprobe:
        args.append("--no-reprobe")
    return _call(args)


@router.post("/rollback/{deploy_id}")
def rollback(deploy_id: str, no_reprobe: bool = False):
    args = ["rollback", deploy_id]
    if no_reprobe:
        args.append("--no-reprobe")
    return _call(args)
