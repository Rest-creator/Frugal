"""Scout routes: target scope, arsenal, probing, and the incident ledger."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .cli_bridge import CliError, run_cli

router = APIRouter(prefix="/api/scout", tags=["scout"])


def _call(args: list[str]):
    try:
        return run_cli(args)
    except CliError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


class TargetSetRequest(BaseModel):
    allow_host: list[str] | None = None
    allow_cidr: list[str] | None = None
    allow_url: list[str] | None = None
    max_rps: float | None = None
    max_concurrency: int | None = None
    max_duration: int | None = None
    clear: bool = False


@router.get("/target")
def get_target():
    return _call(["target", "show"])


@router.post("/target")
def set_target(body: TargetSetRequest):
    args = ["target", "set"]
    for host in body.allow_host or []:
        args += ["--allow-host", host]
    for cidr in body.allow_cidr or []:
        args += ["--allow-cidr", cidr]
    for url in body.allow_url or []:
        args += ["--allow-url", url]
    if body.max_rps is not None:
        args += ["--max-rps", str(body.max_rps)]
    if body.max_concurrency is not None:
        args += ["--max-concurrency", str(body.max_concurrency)]
    if body.max_duration is not None:
        args += ["--max-duration", str(body.max_duration)]
    if body.clear:
        args.append("--clear")
    _call(args)
    return _call(["target", "show"])


@router.get("/target/verify/{target}")
def verify_target(target: str):
    return _call(["target", "verify", target])


@router.get("/arsenal")
def list_arsenal(kind: str | None = None):
    args = ["arsenal", "list"]
    if kind:
        args += ["--kind", kind]
    return _call(args)


@router.get("/arsenal/{item_id}")
def show_arsenal(item_id: str):
    return _call(["arsenal", "show", item_id])


@router.post("/scan")
def scan(target_url: str, include_suppressed: bool = False):
    args = ["scan", target_url]
    if include_suppressed:
        args.append("--all")
    return _call(args)


@router.post("/verify/{incident_id}")
def verify_incident(incident_id: str):
    return _call(["verify", incident_id])


@router.post("/verify")
def verify_all(target: str | None = None, include_mitigated: bool = False):
    args = ["verify", "--all"]
    if target:
        args += ["--target", target]
    if include_mitigated:
        args.append("--include-mitigated")
    return _call(args)


@router.get("/incidents")
def incidents(status: str | None = None, severity: str | None = None, target: str | None = None):
    args = ["incidents"]
    if status:
        args += ["--status", status]
    if severity:
        args += ["--severity", severity]
    if target:
        args += ["--target", target]
    return _call(args)


@router.get("/report/{domain}")
def report(domain: str):
    return _call(["report", domain])


@router.post("/probe/once")
def probe_once(target: str | None = None, item: str | None = None):
    args = ["probe", "once"]
    if target:
        args += ["--target", target]
    if item:
        args += ["--item", item]
    return _call(args)


@router.get("/probe/status")
def probe_status():
    return _call(["probe", "status"])
