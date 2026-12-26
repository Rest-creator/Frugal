"""Scout routes: target scope, arsenal, probing, and the incident ledger."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import config
import scope as scope_mod
from ai import agent_bridge, hypotheses as hypotheses_mod
from arsenal import registry as arsenal_registry
from orchestrator import probe_loop
from reporter.jsonl_log import append_jsonl_rotated, compact_probe_outcome, tail_jsonl
from sandbox import runner as sandbox_runner
from tools import registry as tools_registry
from . import hunt
from .cli_bridge import CliError, CliKilled, kill_active_pass, run_cli, run_cli_killable

router = APIRouter(prefix="/api/scout", tags=["scout"])

DOCKER_TOOL_IMAGES: dict[str, str] = tools_registry.DOCKER_TOOL_IMAGES
_TOOLS_CACHE_TTL_S = 10.0
_tools_cache: dict[str, object] = {"ts": 0.0, "payload": None}

# Sandbox smoke-test results are kept separately and far longer than the cheap
# image-present listing: actually running each tool image under the hardened
# contract costs a container launch apiece, so we don't redo it on every page
# load. Keyed by tool_id -> {ts, ok, detail, duration_ms}.
_SMOKE_CACHE_TTL_S = 900.0
_smoke_cache: dict[str, dict] = {}


def _run_smoke(tool_id: str, *, force: bool = False) -> dict | None:
    """Execute (or return cached) a hardened-sandbox smoke test for one Docker tool.

    Returns None for native tools (nothing to sandbox-test) or an unknown id.
    The result proves the image actually RAN under cap-drop=ALL / read-only /
    network=none, not merely that its layers are present locally.
    """
    tool = tools_registry.get_tool(tool_id)
    if tool is None or tool.runtime != "docker":
        return None
    image = DOCKER_TOOL_IMAGES.get(tool_id)
    if not image:
        return None
    now = time.monotonic()
    cached = _smoke_cache.get(tool_id)
    if not force and cached is not None and (now - float(cached.get("ts") or 0.0)) < _SMOKE_CACHE_TTL_S:
        return cached
    smoke_args = tools_registry.smoke_command(tool_id)
    result = sandbox_runner.smoke_test(image, smoke_args)
    entry = {
        "ts": now,
        "ok": result.ok,
        "detail": result.detail,
        "duration_ms": result.duration_ms,
        "checked_at": time.time(),
    }
    _smoke_cache[tool_id] = entry
    return entry

# Per-probe-run outcomes are durable JSONL under reports/, one line per
# `probe once` call, so the UI has run history to read instead of only the
# latest ledger state — `adversarial_runner`'s own per-run events.jsonl
# lives in a temp dir and is discarded once the sandbox exits.
PROBE_RUNS_FILE = config.PROBE_RUNS_FILE
_HYP_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _append_probe_run(target: str | None, item: str | None, outcome) -> None:
    actual_item, angle_name, compact = compact_probe_outcome(outcome)
    record = {
        "ts": time.time(),
        "target": target,
        "item": item,
        "actual_item": actual_item or item,
        "angle": angle_name,
        "outcome": compact,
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
    allow_path: list[str] | None = None
    allow_repo: list[str] | None = None
    add_host: list[str] | None = None
    add_cidr: list[str] | None = None
    add_url: list[str] | None = None
    add_path: list[str] | None = None
    add_repo: list[str] | None = None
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
    if body.allow_path is not None:
        if body.allow_path:
            for path in body.allow_path:
                args += ["--allow-path", path]
        else:
            args += ["--allow-path", ""]
    for repo in body.allow_repo or []:
        args += ["--allow-repo", repo]
    for host in body.add_host or []:
        args += ["--add-host", host]
    for cidr in body.add_cidr or []:
        args += ["--add-cidr", cidr]
    for url in body.add_url or []:
        args += ["--add-url", url]
    for path in body.add_path or []:
        args += ["--add-path", path]
    for repo in body.add_repo or []:
        args += ["--add-repo", repo]
    if body.max_rps is not None:
        args += ["--max-rps", str(body.max_rps)]
    if body.max_concurrency is not None:
        args += ["--max-concurrency", str(body.max_concurrency)]
    if body.max_duration is not None:
        args += ["--max-duration", str(body.max_duration)]
    if body.clear:
        args.append("--clear")
    return _call(args)


_GH_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


@router.get("/codebases/local")
def list_local_codebases():
    """List immediate subdirectories under the parent projects folder (`~/Projects`)
    with git status and whether each path is currently authorized in `scope.json`."""
    projects_root = config.ROOT.parent.resolve()
    policy = scope_mod.load_scope(config.SCOPE_FILE) or {}
    allowed_paths = {
        str(Path(p).expanduser().resolve())
        for p in (policy.get("allowlisted_paths") or [])
        if isinstance(p, str) and p.strip()
    }
    items: list[dict] = []
    if projects_root.is_dir():
        for entry in sorted(projects_root.iterdir(), key=lambda p: p.name.lower()):
            if entry.name.startswith(".") or not entry.is_dir():
                continue
            resolved = str(entry.resolve())
            items.append({
                "name": entry.name,
                "path": resolved,
                "is_git": (entry / ".git").exists(),
                "authorized": resolved in allowed_paths,
            })
    return {"projects_root": str(projects_root), "codebases": items}


@router.get("/github/repos")
def list_github_repos(limit: int = 50):
    """List repositories accessible via the locally authenticated `gh` CLI."""
    gh_bin = shutil.which("gh")
    if not gh_bin:
        return {"available": False, "error": "`gh` CLI not found on PATH.", "repos": []}
    eff_limit = max(1, min(int(limit), 100))
    try:
        proc = subprocess.run(
            [
                gh_bin,
                "repo",
                "list",
                "--limit",
                str(eff_limit),
                "--json",
                "nameWithOwner,url,isPrivate,updatedAt,defaultBranchRef",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "error": f"Failed to run `gh repo list`: {exc}", "repos": []}
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip().splitlines()[:1]
        return {"available": False, "error": err[0] if err else "`gh` auth required.", "repos": []}
    try:
        raw = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        return {"available": False, "error": f"Invalid JSON from `gh`: {exc}", "repos": []}

    policy = scope_mod.load_scope(config.SCOPE_FILE) or {}
    allowed_repos = set(policy.get("allowlisted_repos") or [])
    repos = [
        {
            "nameWithOwner": r.get("nameWithOwner"),
            "url": r.get("url"),
            "isPrivate": bool(r.get("isPrivate")),
            "updatedAt": r.get("updatedAt"),
            "defaultBranch": (r.get("defaultBranchRef") or {}).get("name") or "main",
            "authorized": r.get("nameWithOwner") in allowed_repos,
        }
        for r in raw
        if isinstance(r, dict) and r.get("nameWithOwner")
    ]
    return {"available": True, "error": None, "repos": repos}


class GithubCloneRequest(BaseModel):
    repo: str


@router.post("/github/clone")
def clone_github_repo(body: GithubCloneRequest):
    """Shallow-clone (or fast-forward pull) an authorized GitHub repo via `gh`
    into `reports/repos/<owner>/<name>` and authorize it in `scope.json`."""
    repo = body.repo.strip()
    if not _GH_REPO_RE.match(repo):
        raise HTTPException(status_code=400, detail=f"Invalid GitHub repo name: {repo!r}")
    gh_bin = shutil.which("gh")
    if not gh_bin:
        raise HTTPException(status_code=422, detail="`gh` CLI is not installed on PATH.")

    owner, name = repo.split("/", 1)
    dest = (config.REPORTS_DIR / "repos" / owner / name).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)

    try:
        if (dest / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(dest), "pull", "--ff-only"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            action = "updated"
        else:
            proc = subprocess.run(
                [gh_bin, "repo", "clone", repo, str(dest), "--", "--depth", "1"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            action = "cloned"
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HTTPException(status_code=502, detail=f"GitHub clone/pull failed: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
        raise HTTPException(status_code=502, detail=f"GitHub clone/pull failed: {err}")

    policy = scope_mod.load_scope(config.SCOPE_FILE) or scope_mod.default_policy()
    paths = list(policy.get("allowlisted_paths") or [])
    if str(dest) not in paths:
        paths.append(str(dest))
    repos = list(policy.get("allowlisted_repos") or [])
    if repo not in repos:
        repos.append(repo)
    policy["allowlisted_paths"] = paths
    policy["allowlisted_repos"] = repos
    scope_mod.save_scope(policy, scope_path=config.SCOPE_FILE)

    return {
        "ok": True,
        "action": action,
        "repo": repo,
        "path": str(dest),
        "scope": scope_mod.load_scope(config.SCOPE_FILE),
    }


@router.get("/target/verify/{target}")
def verify_target(target: str):
    # `target verify` exits 1 when the target is blocked, which is a normal
    # JSON outcome (not a call failure).
    return _call(["target", "verify", target], tolerate_nonzero=True)


@router.get("/arsenal")
def list_arsenal(kind: str | None = None):
    args = ["arsenal", "list"]
    if kind:
        args += ["--kind", kind]
    return _call(args)


@router.get("/tools")
def list_tools(refresh: bool = False, smoke: bool = False):
    """Return all cyber tools at Frugal Scout's disposal (native + Docker)
    plus active executable arsenal modules and real Docker image readiness.

    `smoke=true` additionally RUNS each Docker tool under the hardened sandbox
    (cap-drop=ALL, read-only rootfs, network=none) and reports whether it truly
    executes there — not just whether its image is pulled. That is slower (a
    container launch per tool), so it is opt-in; otherwise any previously-cached
    smoke result is attached without re-running it."""
    now = time.monotonic()
    if smoke:
        # Running smoke tests both refreshes and must not serve the cheap cache.
        refresh = True
        for _tool in tools_registry.list_tools(include_docker=True):
            if _tool.runtime == "docker":
                _run_smoke(_tool.id)
    cached = _tools_cache.get("payload")
    if not refresh and cached is not None and (now - float(_tools_cache.get("ts") or 0.0)) < _TOOLS_CACHE_TTL_S:
        return cached

    docker_ok, docker_detail = sandbox_runner.docker_available()
    arsenal_items = arsenal_registry.list_arsenal()

    arsenal_by_id = {item["id"]: item for item in arsenal_items}
    linked_by_tool: dict[str, list[str]] = {}
    arsenal_out: list[dict] = []

    for item in arsenal_items:
        data = item.get("data") or {}
        tool_ids: list[str] = []
        if data.get("tool_id"):
            tool_ids.append(str(data["tool_id"]))
        for sec in data.get("secondary_tools") or []:
            if sec and str(sec) not in tool_ids:
                tool_ids.append(str(sec))
        if item["kind"] == "chain":
            for step in data.get("steps") or []:
                sub = arsenal_by_id.get(step.get("item_id", ""))
                sub_tid = (sub.get("data") or {}).get("tool_id") if sub else None
                if sub_tid and str(sub_tid) not in tool_ids:
                    tool_ids.append(str(sub_tid))
        for tid in tool_ids:
            linked_by_tool.setdefault(tid, []).append(item["id"])
        arsenal_out.append({
            "id": item["id"],
            "kind": item["kind"],
            "source": item["source"],
            "version": item["version"],
            "target_types": list(item.get("target_types") or []),
            "angle_summary": item.get("angle_summary", ""),
            "description": item.get("description", ""),
            "tool_ids": tool_ids,
        })

    tools_out: list[dict] = []
    for tool in tools_registry.list_tools(include_docker=True):
        _exec_path, source = tool.resolve_executable()
        image = DOCKER_TOOL_IMAGES.get(tool.id)
        pull_cmd = f"docker pull {image}" if image else None
        if tool.runtime == "native":
            available = True
            status_detail = "ready (native)"
        elif not docker_ok:
            available = False
            status_detail = f"docker unavailable: {docker_detail}"
        elif image:
            img_ok, img_detail = sandbox_runner.image_available(image)
            available = img_ok
            status_detail = "ready" if img_ok else img_detail
        else:
            available = False
            status_detail = "unknown docker image"

        # Attach any cached sandbox smoke result (ran the image under the hardened
        # contract), and derive an honest tri-state badge:
        #   verified  — image actually executed in the sandbox
        #   failed    — image is present but broke under the sandbox
        #   present   — image is pulled but has NOT been sandbox-verified yet
        #   native/unavailable per runtime
        smoke_entry = _smoke_cache.get(tool.id)
        smoke_out = None
        if smoke_entry is not None:
            smoke_out = {
                "ok": bool(smoke_entry.get("ok")),
                "detail": smoke_entry.get("detail"),
                "duration_ms": smoke_entry.get("duration_ms"),
                "checked_at": smoke_entry.get("checked_at"),
            }
        if tool.runtime == "native":
            smoke_status = "native"
        elif not available:
            smoke_status = "unavailable"
        elif smoke_entry is None:
            smoke_status = "present"
        else:
            smoke_status = "verified" if smoke_entry.get("ok") else "failed"

        tools_out.append({
            "id": tool.id,
            "name": tool.name,
            "category": tool.category,
            "runtime": tool.runtime,
            "description": tool.description,
            "target_types": list(tool.target_types),
            "source": source,
            "image": image,
            "available": available,
            "status_detail": status_detail,
            "pull_cmd": pull_cmd,
            "smoke_status": smoke_status,
            "smoke": smoke_out,
            "linked_arsenal_ids": sorted(linked_by_tool.get(tool.id, [])),
        })

    payload = {
        "docker": {"available": docker_ok, "detail": docker_detail},
        "tools": tools_out,
        "arsenal": arsenal_out,
    }
    _tools_cache["ts"] = now
    _tools_cache["payload"] = payload
    return payload


@router.post("/tools/{tool_id}/smoke")
def smoke_tool(tool_id: str):
    """Actually run one Docker tool under the hardened sandbox and report whether
    it executes there. This is the honest readiness check behind the "verified"
    badge: it launches the image with cap-drop=ALL, read-only rootfs, and
    network=none, runs its version/help probe, and reports pass/fail + duration.
    Invalidates the cheap `/tools` listing cache so the new status shows at once."""
    tool = tools_registry.get_tool(tool_id)
    if tool is None:
        raise HTTPException(status_code=404, detail=f"Unknown tool_id '{tool_id}'.")
    if tool.runtime != "docker":
        raise HTTPException(status_code=422, detail=f"Tool '{tool_id}' is {tool.runtime}; only Docker tools are sandbox-smoke-tested.")
    entry = _run_smoke(tool_id, force=True)
    if entry is None:
        raise HTTPException(status_code=422, detail=f"No sandbox smoke command is defined for '{tool_id}'.")
    _tools_cache["ts"] = 0.0  # force the next /tools listing to rebuild with this result
    return {
        "tool_id": tool_id,
        "image": DOCKER_TOOL_IMAGES.get(tool_id),
        "ok": bool(entry.get("ok")),
        "smoke_status": "verified" if entry.get("ok") else "failed",
        "detail": entry.get("detail"),
        "duration_ms": entry.get("duration_ms"),
        "checked_at": entry.get("checked_at"),
    }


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
    resolved_slot = probe_loop.normalize_probe_target(target) if target else "default"
    if hunt.controller.is_active(target if target else None):
        raise HTTPException(
            status_code=409,
            detail=f"Continuous hunt is already active for {target or 'this target'} — stop it before running a single pass.",
        )
    args = ["probe", "once"]
    if target:
        args += ["--target", target]
    if item:
        args += ["--item", item]
    try:
        outcome = run_cli_killable(args, tolerate_nonzero=True, slot_key=resolved_slot)
    except CliKilled:
        outcome = {"ok": False, "killed": True, "error": "Pass stopped via kill switch."}
    except CliError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _append_probe_run(target, item, outcome)
    return outcome


@router.post("/probe/kill")
def probe_kill():
    """Stop all in-flight `probe once` passes (and active continuous hunts),
    if any, and remove any sandbox containers they spawned. Safe to call with
    nothing running — just a no-op container sweep in that case."""
    if hunt.controller.is_active():
        return hunt.controller.stop()
    return kill_active_pass()


@router.post("/probe/reset-breaker")
def probe_reset_breaker(target: str | None = None):
    """Reset the probe circuit breaker (for one target or globally) and return
    flattened probe status."""
    state = hunt.controller.reset_breaker(target=target)
    raw = _call(["probe", "status"])
    open_upgrades = raw.get("open_upgrade_requests", []) if isinstance(raw, dict) else []
    return {**state, "open_upgrade_requests": open_upgrades}


class HuntStartRequest(BaseModel):
    target: str | None = None
    targets: list[str] | None = None
    all_targets: bool = False
    item: str | None = None
    interval_s: int = 15
    max_passes: int | None = None
    reset_breaker: bool = False


@router.get("/hunt/status")
def hunt_status():
    return hunt.controller.status()


@router.post("/hunt/start")
def hunt_start(body: HuntStartRequest | None = None):
    req = body or HuntStartRequest()
    try:
        return hunt.controller.start(
            target=req.target,
            targets=req.targets,
            all_targets=req.all_targets,
            item=req.item,
            interval_s=req.interval_s,
            max_passes=req.max_passes,
            reset_breaker=req.reset_breaker,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ValueError, LookupError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/hunt/stop")
def hunt_stop(target: str | None = None):
    return hunt.controller.stop(target=target)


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

    allowed, reason = scope_mod.validate_path(target, scope_path=config.SCOPE_FILE)
    if not allowed:
        raise HTTPException(status_code=403, detail=f"SCOPE BLOCKED: {reason}")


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

    if hunt.controller.is_active(target):
        raise HTTPException(
            status_code=409,
            detail=f"Continuous hunt is active for {target} — stop it before dispatching a single hypothesis.",
        )

    dispatched_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    hypotheses_mod.update_hypothesis_status(
        hypothesis_id,
        status="running",
        dispatched_at=dispatched_at,
    )

    args = ["probe", "once", "--target", target, "--item", item_id]
    try:
        outcome = run_cli_killable(
            args,
            tolerate_nonzero=True,
            slot_key=probe_loop.normalize_probe_target(target),
        )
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
