"""Scout routes: target scope, arsenal, probing, and the incident ledger."""
from __future__ import annotations

import json
import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import config
from .cli_bridge import CliError, run_cli

router = APIRouter(prefix="/api/scout", tags=["scout"])

# Per-probe-run outcomes are durable JSONL under reports/, one line per
# `probe once` call, so the UI has run history to read instead of only the
# latest ledger state — `adversarial_runner`'s own per-run events.jsonl
# lives in a temp dir and is discarded once the sandbox exits.
PROBE_RUNS_FILE = config.REPORTS_DIR / "probe_runs.jsonl"


def _append_probe_run(target: str | None, item: str | None, outcome) -> None:
    PROBE_RUNS_FILE.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "ts": time.time(),
        "target": target,
        "item": item,
        "outcome": outcome,
    }
    with PROBE_RUNS_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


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
    outcome = _call(args)
    _append_probe_run(target, item, outcome)
    return outcome


@router.get("/probe/runs")
def probe_runs(limit: int = 50):
    """Durable history of `probe once` outcomes (newest last), so the UI
    can show a run timeline without re-running anything or scraping text."""
    if not PROBE_RUNS_FILE.exists():
        return []
    lines = PROBE_RUNS_FILE.read_text(encoding="utf-8").splitlines()
    records = []
    for line in lines[-max(limit, 0):]:
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


@router.get("/probe/status")
def probe_status():
    return _call(["probe", "status"])
