"""Scout routes: target scope, arsenal, probing, and the incident ledger."""
from __future__ import annotations

import json
import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import config
from .cli_bridge import CliError, CliKilled, kill_active_pass, run_cli, run_cli_killable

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


def _call(args: list[str], *, tolerate_nonzero: bool = False):
    try:
        return run_cli(args, tolerate_nonzero=tolerate_nonzero)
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


@router.get("/evidence/graph")
def evidence_graph(target: str | None = None):
    """A structured evidence graph built from real data, not a mock:
    nodes are arsenal tools, edges are the chain steps already defined in
    arsenal/*/chains/*.json (e.g. http_endpoint_enum's discovered surfaces
    feeding web-baseline-headers), and each node is annotated with the
    incidents that tool_id actually produced (from the incident ledger) —
    so the graph shows what a chain *can* do and what it *has* found.
    """
    chains = _call(["arsenal", "list", "--kind", "chain"])
    incidents = _call(["incidents"] + (["--target", target] if target else []))

    by_tool: dict[str, list[dict]] = {}
    for inc in incidents:
        by_tool.setdefault(inc.get("tool_id", "unknown"), []).append(inc)

    def _node(tool_id: str) -> dict:
        found = by_tool.get(tool_id, [])
        return {
            "id": tool_id,
            "incident_count": len(found),
            "open_count": sum(1 for i in found if i.get("status") == "open"),
            "max_severity": max(
                (i.get("severity", "info") for i in found),
                key=lambda s: ["info", "low", "medium", "high", "critical"].index(s)
                if s in ["info", "low", "medium", "high", "critical"]
                else 0,
                default=None,
            ),
        }

    graph_chains = []
    seen_tools: set[str] = set()
    for chain_summary in chains:
        detail = _call(["arsenal", "show", chain_summary["id"]])
        steps = (detail.get("data") or {}).get("steps", [])
        nodes = [_node(s["item_id"]) for s in steps]
        for s in steps:
            seen_tools.add(s["item_id"])
        edges = [
            {
                "from": steps[i]["item_id"],
                "to": steps[i + 1]["item_id"],
                "input_source": steps[i + 1].get("input_source", "target"),
            }
            for i in range(len(steps) - 1)
        ]
        graph_chains.append({
            "chain_id": chain_summary["id"],
            "description": chain_summary.get("description", ""),
            "nodes": nodes,
            "edges": edges,
        })

    # Tools that produced evidence but aren't part of any known chain yet —
    # surfaced separately so standalone probes aren't silently dropped.
    unchained = [_node(tid) for tid in by_tool if tid not in seen_tools]

    return {"chains": graph_chains, "unchained": unchained}


@router.post("/scan")
def scan(target_url: str, include_suppressed: bool = False):
    args = ["scan", target_url]
    if include_suppressed:
        args.append("--all")
    return _call(args)


@router.post("/verify/{incident_id}")
def verify_incident(incident_id: str):
    # Exit code encodes pass/fail of the re-check, not a request failure —
    # a STILL OPEN result is a normal, successful call.
    return _call(["verify", incident_id], tolerate_nonzero=True)


@router.post("/verify")
def verify_all(target: str | None = None, include_mitigated: bool = False):
    args = ["verify", "--all"]
    if target:
        args += ["--target", target]
    if include_mitigated:
        args.append("--include-mitigated")
    return _call(args, tolerate_nonzero=True)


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
    """`probe once` exits non-zero whenever the pass itself reports
    `ok: false` — e.g. a tool in the rotation timed out or hit scope-
    clamped friction — which is a normal, informative outcome (surfaced to
    the operator as a result), not a call failure. tolerate_nonzero=True
    mirrors the fix already applied to /verify and /forge/upgrades/eval."""
    args = ["probe", "once"]
    if target:
        args += ["--target", target]
    if item:
        args += ["--item", item]
    try:
        outcome = run_cli_killable(args, tolerate_nonzero=True)
    except CliKilled:
        outcome = {"ok": False, "killed": True, "error": "Pass stopped via kill switch."}
    except CliError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _append_probe_run(target, item, outcome)
    return outcome


@router.post("/probe/kill")
def probe_kill():
    """Stop the in-flight `probe once` pass, if any, and remove any sandbox
    containers it spawned. Safe to call with nothing running — just a no-op
    container sweep in that case."""
    return kill_active_pass()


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


@router.get("/probe/tool-events")
def probe_tool_events(run_id: str | None = None, limit: int = 500):
    """Per-tool telemetry/log lines for `probe once` passes — same file the
    WebSocket tails live, exposed here so a client that opens the
    Coordinator mid-pass (or after one finished) can fetch scrollback
    instead of only seeing events emitted after it connects."""
    if not config.TOOL_EVENTS_FILE.exists():
        return []
    lines = config.TOOL_EVENTS_FILE.read_text(encoding="utf-8").splitlines()
    records = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if run_id and rec.get("run_id") != run_id:
            continue
        records.append(rec)
    return records[-max(limit, 0):]


@router.get("/probe/status")
def probe_status():
    """`frugal probe status --json` nests the real fields under `state`
    (plus a sibling `open_upgrade_requests`) — flatten `state` to the top
    level here so every consumer (ProbeStatus type, CockpitView, RunBar)
    can read `pass_count`/`circuit_open`/`last_target` directly instead of
    each needing to know about the CLI's own wrapping shape."""
    raw = _call(["probe", "status"])
    state = raw.get("state", {}) if isinstance(raw, dict) else {}
    return {**state, "open_upgrade_requests": raw.get("open_upgrade_requests", [])}
