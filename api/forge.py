"""Forge routes: the IGM -> IEM -> human-approval -> deploy pipeline.

This module never writes an approval record or `live.py` itself — every
mutating route is a direct pass-through to the CLI commands that already
enforce those gates (`approve`, `deploy`, `rollback`), so the backend adds
no new authority beyond what a human at the terminal already has.
"""
from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

from fastapi import APIRouter, HTTPException

import config
from .cli_bridge import CliError, run_cli

router = APIRouter(prefix="/api/forge", tags=["forge"])

_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _safe_id(value: str) -> str:
    """Candidate/verdict/deploy IDs end up in filesystem paths below — reject
    anything that isn't the plain `PREFIX-hex` shape so a crafted id can't
    path-traverse out of candidates/verdicts/deploy_actor."""
    if not _ID_RE.match(value):
        raise HTTPException(status_code=400, detail=f"Invalid id: {value!r}")
    return value


def _call(args: list[str], *, tolerate_nonzero: bool = False):
    try:
        return run_cli(args, tolerate_nonzero=tolerate_nonzero)
    except CliError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _call_text(args: list[str]):
    """For `approve`/`deploy`/`rollback`: these subcommands don't accept
    --json at all (run_cli's automatic --json append makes them fail
    argparse outright), so call them with json_output=False and surface
    the raw stdout/stderr instead."""
    try:
        return run_cli(args, json_output=False)
    except CliError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/upgrades")
def list_upgrades():
    return _call(["upgrades"])


@router.post("/upgrades/eval")
def eval_upgrade(request_id: str | None = None, deterministic: bool = False, provider: str = "auto"):
    # `upgrades --eval` (cmd_upgrades) requires a request_id; the "defaults
    # to oldest open request" behavior lives in `igm eval` (cmd_igm_eval),
    # so that's the subcommand to call when request_id is omitted.
    args = ["igm", "eval"]
    if request_id:
        args.append(request_id)
    if deterministic:
        args.append("--deterministic")
    args += ["--provider", provider]
    # Exit code reflects the verdict (approved/rejected), not call success —
    # a rejected candidate is still a valid, informative result.
    return _call(args, tolerate_nonzero=True)


@router.post("/approve/{verdict_id}")
def approve(verdict_id: str, by: str, notes: str = ""):
    """Records human approval. `by` must be supplied by the authenticated
    operator — this route never infers or defaults an approver identity.

    cmd_approve falls back to the server process's OS user
    (`getpass.getuser()`) when `--by` is falsy, including an empty string —
    so a blank `by` here would silently misattribute the approval. Reject
    it outright rather than let that fallback fire.
    """
    if not by.strip():
        raise HTTPException(status_code=400, detail="An approver name is required.")
    return _call_text(["approve", _safe_id(verdict_id), "--by", by.strip(), "--notes", notes])


@router.post("/deploy/{verdict_id}")
def deploy(verdict_id: str, no_reprobe: bool = False):
    args = ["deploy", _safe_id(verdict_id)]
    if no_reprobe:
        args.append("--no-reprobe")
    return _call_text(args)


@router.post("/rollback/{deploy_id}")
def rollback(deploy_id: str, no_reprobe: bool = False):
    args = ["rollback", _safe_id(deploy_id)]
    if no_reprobe:
        args.append("--no-reprobe")
    return _call_text(args)


def _verdict_by_candidate() -> dict[str, dict]:
    """Map candidate_id -> its most recent verdict summary. Verdict records
    carry no timestamp of their own, so file mtime (ordered oldest-first,
    last write wins) is the best available proxy for "most recent"."""
    verdict_by_candidate: dict[str, dict] = {}
    if not config.VERDICTS_DIR.exists():
        return verdict_by_candidate
    paths = sorted(config.VERDICTS_DIR.glob("VERDICT-*.json"), key=lambda p: p.stat().st_mtime)
    for path in paths:
        try:
            v = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        verdict_by_candidate[v.get("candidate_id", "")] = {
            "verdict_id": v.get("verdict_id"),
            "verdict": v.get("verdict"),
        }
    return verdict_by_candidate


@router.get("/candidates")
def list_candidates():
    """Candidates IGM has generated, read straight off disk (there's no CLI
    listing command for these) — each annotated with its verdict if IEM has
    already evaluated it."""
    verdict_by_candidate = _verdict_by_candidate()

    out = []
    if config.CANDIDATES_DIR.exists():
        for d in sorted(config.CANDIDATES_DIR.iterdir()):
            cand_file = d / "candidate.json"
            if not d.is_dir() or not cand_file.exists():
                continue
            try:
                cand = json.loads(cand_file.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            out.append({**cand, "latest_verdict": verdict_by_candidate.get(cand.get("id", ""))})
    return out


@router.get("/candidates/{candidate_id}")
def get_candidate_diff(candidate_id: str):
    """The candidate's rationale plus a unified diff between the tool it
    read as a baseline and the artifact it proposes — the Candidate Diff
    Viewer's data source."""
    cand_dir = config.CANDIDATES_DIR / _safe_id(candidate_id)
    cand_file = cand_dir / "candidate.json"
    if not cand_file.exists():
        raise HTTPException(status_code=404, detail="Candidate not found.")
    cand = json.loads(cand_file.read_text())
    cand["latest_verdict"] = _verdict_by_candidate().get(cand.get("id", ""))

    def _read(rel: str | None) -> list[str]:
        if not rel:
            return []
        p = (config.ROOT / rel).resolve()
        if config.ROOT not in p.parents and p != config.ROOT:
            return []
        try:
            return p.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        except OSError:
            return []

    base_lines = _read(cand.get("base_source_read"))
    new_lines = _read(cand.get("diff_or_new_artifact"))
    diff = list(
        difflib.unified_diff(
            base_lines,
            new_lines,
            fromfile=cand.get("base_source_read") or "(new file)",
            tofile=cand.get("diff_or_new_artifact") or "",
        )
    )
    return {"candidate": cand, "diff": "".join(diff)}


@router.get("/verdicts")
def list_verdicts():
    out = []
    if config.VERDICTS_DIR.exists():
        for path in sorted(config.VERDICTS_DIR.glob("VERDICT-*.json")):
            try:
                v = json.loads(path.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            approved = (config.APPROVALS_DIR / f"{v.get('verdict_id')}.json").exists()
            out.append({
                "verdict_id": v.get("verdict_id"),
                "candidate_id": v.get("candidate_id"),
                "verdict": v.get("verdict"),
                "rejection_reason": v.get("rejection_reason"),
                "gates_passed": sum(1 for r in v.get("benchmark_results", []) if r.get("pass")),
                "gates_total": len(v.get("benchmark_results", [])),
                "approved": approved,
            })
    return out


@router.get("/verdicts/{verdict_id}")
def get_verdict(verdict_id: str):
    path = config.VERDICTS_DIR / f"{_safe_id(verdict_id)}.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Verdict not found.")
    v = json.loads(path.read_text())
    v["approved"] = (config.APPROVALS_DIR / f"{verdict_id}.json").exists()
    return v


@router.get("/deployments")
def list_deployments():
    if not config.DEPLOY_LEDGER_FILE.exists():
        return []
    out = []
    for line in config.DEPLOY_LEDGER_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return list(reversed(out))
