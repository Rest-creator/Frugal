"""Scout routes: target scope, arsenal, probing, and the incident ledger."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import config
import scope as scope_mod
from ai import agent_bridge, hypotheses as hypotheses_mod
from arsenal import registry as arsenal_registry
from reporter.jsonl_log import append_jsonl_rotated, tail_jsonl
from .cli_bridge import CliError, CliKilled, kill_active_pass, run_cli, run_cli_killable

router = APIRouter(prefix="/api/scout", tags=["scout"])

# Per-probe-run outcomes are durable JSONL under reports/, one line per
# `probe once` call, so the UI has run history to read instead of only the
# latest ledger state — `adversarial_runner`'s own per-run events.jsonl
# lives in a temp dir and is discarded once the sandbox exits.
PROBE_RUNS_FILE = config.PROBE_RUNS_FILE
_HYP_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _append_probe_run(target: str | None, item: str | None, outcome) -> None:
    record = {
        "ts": time.time(),
        "target": target,
        "item": item,
        "outcome": outcome,
    }
    append_jsonl_rotated(
        PROBE_RUNS_FILE,
        record,
        max_bytes=config.PROBE_RUNS_MAX_BYTES,
        backup_count=config.PROBE_RUNS_BACKUP_COUNT,
    )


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
    return tail_jsonl(PROBE_RUNS_FILE, limit=max(limit, 0))


@router.get("/probe/tool-events")
def probe_tool_events(run_id: str | None = None, limit: int = 500):
    """Per-tool telemetry/log lines for `probe once` passes — same file the
    WebSocket tails live, exposed here so a client that opens the
    Coordinator mid-pass (or after one finished) can fetch scrollback
    instead of only seeing events emitted after it connects."""
    predicate = (lambda rec: rec.get("run_id") == run_id) if run_id else None
    return tail_jsonl(config.TOOL_EVENTS_FILE, limit=max(limit, 0), predicate=predicate)


class HypothesisGenerateRequest(BaseModel):
    target: str | None = None
    agent: str | None = None


@router.get("/hypotheses")
def get_hypotheses(target: str | None = None):
    """Return the current grounded context packet, stored hypotheses, and installed local CLIs."""
    store = hypotheses_mod.load_hypotheses_store()
    packet = hypotheses_mod.build_hypothesis_context_packet(target=target)
    return {
        "context_packet": packet,
        "hypotheses": store["hypotheses"],
        "generated_at": store["generated_at"],
        "agent": store["agent"],
        "elapsed_s": store["elapsed_s"],
        "installed_agents": agent_bridge.detect_installed_agents(),
    }


@router.post("/hypotheses/generate")
def generate_hypotheses(body: HypothesisGenerateRequest | None = None):
    """Invoke the local CLI agent bridge against the compact Evidence Graph context packet."""
    req = body or HypothesisGenerateRequest()
    result = hypotheses_mod.generate_hypotheses(target=req.target, agent=req.agent)
    if not result["ok"]:
        raise HTTPException(status_code=502, detail=result["error"] or "Hypothesis generation failed.")
    return {
        "ok": True,
        "agent": result["agent"],
        "elapsed_s": result["elapsed_s"],
        "generated_at": result["generated_at"],
        "warnings": result["warnings"],
        "context_packet": result["context_packet"],
        "hypotheses": result["hypotheses"],
    }


def _validate_hypothesis_target_fail_closed(target: str) -> None:
    """Enforce fail-closed scope validation before dispatching any hypothesis probe."""
    is_network = target.startswith(("http://", "https://")) or not Path(target).expanduser().exists()
    if is_network:
        allowed, reason = scope_mod.validate_target(target, scope_path=config.SCOPE_FILE)
        if not allowed:
            raise HTTPException(status_code=403, detail=f"SCOPE BLOCKED: {reason}")
        return

    resolved = Path(target).expanduser().resolve()
    root = config.ROOT.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise HTTPException(
            status_code=403,
            detail=f"SCOPE BLOCKED: local path '{target}' is outside repository root.",
        ) from exc


@router.post("/hypotheses/{hypothesis_id}/run")
def run_hypothesis(hypothesis_id: str):
    """Scope-check a stored hypothesis fail-closed and dispatch it into the Coordinator."""
    if not _HYP_ID_RE.match(hypothesis_id):
        raise HTTPException(status_code=400, detail=f"Invalid hypothesis id: {hypothesis_id!r}")

    hyp = hypotheses_mod.find_hypothesis(hypothesis_id)
    if hyp is None:
        raise HTTPException(status_code=404, detail=f"Hypothesis not found: {hypothesis_id}")

    spec = hyp.get("probe_spec") or {}
    item_id = str(spec.get("item_id") or "").strip()
    target = str(spec.get("target") or "").strip()
    if not item_id or not target:
        raise HTTPException(status_code=422, detail="Hypothesis probe_spec is missing item_id or target.")

    if arsenal_registry.get_arsenal_item(item_id) is None:
        raise HTTPException(status_code=422, detail=f"Arsenal item not found: {item_id}")

    _validate_hypothesis_target_fail_closed(target)

    dispatched_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    hypotheses_mod.update_hypothesis_status(
        hypothesis_id,
        status="running",
        dispatched_at=dispatched_at,
    )

    args = ["probe", "once", "--target", target, "--item", item_id]
    try:
        outcome = run_cli_killable(args, tolerate_nonzero=True)
    except CliKilled:
        outcome = {"ok": False, "killed": True, "error": "Pass stopped via kill switch."}
    except CliError as exc:
        hypotheses_mod.update_hypothesis_status(
            hypothesis_id,
            status="failed",
            last_run={
                "ok": False,
                "killed": False,
                "error": str(exc),
                "tool_events_run_id": None,
                "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
        )
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _append_probe_run(target, item_id, outcome)
    final_status = "completed" if outcome.get("ok") else ("killed" if outcome.get("killed") else "failed")
    hypotheses_mod.update_hypothesis_status(
        hypothesis_id,
        status=final_status,
        last_run={
            "ok": bool(outcome.get("ok")),
            "killed": bool(outcome.get("killed")),
            "error": outcome.get("error"),
            "tool_events_run_id": outcome.get("tool_events_run_id"),
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    )
    return {
        "ok": bool(outcome.get("ok")),
        "hypothesis_id": hypothesis_id,
        "item_id": item_id,
        "target": target,
        "outcome": outcome,
    }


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
