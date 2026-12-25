"""Grounded Hypothesis Engine for Frugal v2 Stage 3.

Builds a compact JSON context packet strictly from real observed state (scope,
open incidents, recent `fact_discovered` events, discovered surfaces, open
friction signals, and available `arsenal/` items), invokes the existing local
CLI agent bridge (`ai.agent_bridge.invoke_local_agent`), and strictly validates
every proposed hypothesis so hallucinated tool IDs or ungrounded entries are
rejected before persistence or dispatch.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope as scope_mod  # noqa: E402
from ai import agent_bridge  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from orchestrator import probe_loop  # noqa: E402
from reporter import incident_ledger  # noqa: E402
from reporter.jsonl_log import tail_jsonl  # noqa: E402

HYPOTHESIS_SYSTEM_PROMPT = """You are Frugal's grounded security hypothesis generator.
Analyze ONLY the provided JSON context packet (scope, open incidents, discovered surfaces,
recent facts, open friction signals, and available arsenal tools). Never invent targets,
tool IDs, endpoints, or evidence IDs.

Respond ONLY with a valid JSON array of 1 to 5 testable follow-up hypotheses (no prose
before or after the JSON). Each element must match this exact schema:
[
  {
    "title": "Short testable hypothesis title",
    "rationale": "Concise reasoning grounded in the packet's evidence",
    "evidence_refs": ["INC-...", "UPGRADE_REQUEST-...", "tool_events.jsonl#..."],
    "probe_spec": {
      "item_id": "<exact id from available_arsenal>",
      "target": "<exact authorized target or discovered surface from packet>",
      "args": {}
    }
  }
]

Rules:
- `probe_spec.item_id` MUST exactly match an `id` in `available_arsenal`.
- `probe_spec.target` MUST be inside `scope_summary` (or match `target`).
- `probe_spec.args` must be a flat JSON object of scalar values (or `{}`).
- Every hypothesis must cite at least one concrete reference in `evidence_refs` when available.
"""

_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)


def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _load_open_friction(candidates_dir: Path, limit: int = 15) -> list[dict[str, Any]]:
    if not candidates_dir.exists():
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(candidates_dir.glob("UPGRADE_REQUEST-*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and data.get("status", "open") == "open":
            out.append({
                "request_id": data.get("request_id"),
                "arsenal_item_id": data.get("arsenal_item_id"),
                "friction_type": data.get("friction_type"),
                "evidence_summary": str(data.get("evidence_summary") or "")[:200],
            })
        if len(out) >= limit:
            break
    return out


def build_hypothesis_context_packet(
    *,
    target: str | None = None,
    scope_path: Path = config.SCOPE_FILE,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    tool_events_path: Path = config.TOOL_EVENTS_FILE,
    candidates_dir: Path = config.CANDIDATES_DIR,
    probe_state_path: Path = config.PROBE_STATE_FILE,
    default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    live_dir: Path = config.ARSENAL_LIVE_DIR,
) -> dict[str, Any]:
    """Assemble a compact, strictly factual JSON packet for Stage 3."""
    policy = scope_mod.load_scope(scope_path) or {}
    probe_state = probe_loop.load_probe_state(probe_state_path)

    allow_hosts = list(policy.get("allowlisted_hosts") or [])
    allow_urls = list(policy.get("allowlisted_urls") or [])
    resolved_target = (
        (target.strip() if target else None)
        or probe_state.get("last_target")
        or (allow_urls[0] if allow_urls else None)
        or (f"https://{allow_hosts[0]}" if allow_hosts else None)
    )

    raw_incidents = incident_ledger.query_incidents(
        status="open",
        target=resolved_target if target else None,
        ledger_path=ledger_path,
    )
    open_incidents = [
        {
            "incident_id": inc.get("incident_id"),
            "vuln_class": inc.get("vuln_class"),
            "severity": inc.get("severity"),
            "title": inc.get("title"),
            "tool_id": inc.get("tool_id"),
            "location": inc.get("location"),
            "affected_paths": list(inc.get("affected_paths") or [])[:5],
            "evidence_snippet": str((inc.get("evidence") or {}).get("snippet") or "")[:200],
        }
        for inc in raw_incidents[:20]
    ]

    all_facts = tail_jsonl(
        tool_events_path,
        limit=100,
        predicate=lambda rec: rec.get("kind") == "fact_discovered",
    )
    latest_run_id = all_facts[-1].get("run_id") if all_facts else None
    run_facts = [f for f in all_facts if f.get("run_id") == latest_run_id] if latest_run_id else all_facts
    selected_facts = (run_facts or all_facts)[-25:]

    recent_facts = [
        {
            "fact_type": f.get("fact_type"),
            "tool_id": f.get("tool_id"),
            "summary": str(f.get("summary") or "")[:160],
            "raw_ref": f.get("raw_ref"),
        }
        for f in selected_facts
    ]

    seen_surfaces: set[str] = set()
    discovered_surfaces: list[str] = []

    def _add_surface(val: Any) -> None:
        s = str(val or "").strip()
        if s and s not in seen_surfaces and len(discovered_surfaces) < 30:
            seen_surfaces.add(s)
            discovered_surfaces.append(s)

    for f in selected_facts:
        if f.get("fact_type") == "surface":
            _add_surface(f.get("summary"))
    for inc in raw_incidents[:20]:
        _add_surface(inc.get("location"))
        for p in (inc.get("affected_paths") or [])[:5]:
            _add_surface(p)

    open_friction = _load_open_friction(candidates_dir, limit=15)

    arsenal_items = arsenal_registry.list_arsenal(
        default_dir=default_dir,
        live_dir=live_dir,
    )
    available_arsenal = [
        {
            "id": item.get("id"),
            "kind": item.get("kind"),
            "target_types": list(item.get("target_types") or []),
            "description": str(item.get("description") or "")[:160],
        }
        for item in arsenal_items
    ]

    return {
        "target": resolved_target,
        "run_id": latest_run_id,
        "scope_summary": {
            "allowlisted_hosts": allow_hosts,
            "allowlisted_urls": allow_urls,
            "max_rps": policy.get("max_rps"),
            "max_concurrency": policy.get("max_concurrency"),
            "max_duration_s": policy.get("max_duration_s"),
        },
        "open_incidents": open_incidents,
        "discovered_surfaces": discovered_surfaces,
        "recent_facts": recent_facts,
        "open_friction_signals": open_friction,
        "available_arsenal": available_arsenal,
    }


def _extract_json_array(raw_text: str) -> list[Any]:
    text = raw_text.strip()
    if not text:
        raise ValueError("Agent returned empty output.")

    candidates: list[str] = [text]
    for match in _FENCE_RE.finditer(text):
        candidates.insert(0, match.group(1).strip())

    first_bracket = text.find("[")
    last_bracket = text.rfind("]")
    if first_bracket != -1 and last_bracket > first_bracket:
        candidates.append(text[first_bracket : last_bracket + 1])

    last_err: Exception | None = None
    for cand in candidates:
        try:
            parsed = json.loads(cand)
        except json.JSONDecodeError as exc:
            last_err = exc
            continue
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, dict) and isinstance(parsed.get("hypotheses"), list):
            return parsed["hypotheses"]
    raise ValueError(f"Could not parse JSON array from agent output: {last_err or 'not a list'}")


def _sanitize_args(raw_args: Any) -> dict[str, str | int | float | bool]:
    if not isinstance(raw_args, dict):
        return {}
    clean: dict[str, str | int | float | bool] = {}
    for k, v in raw_args.items():
        if not isinstance(k, str) or not k.strip():
            continue
        if isinstance(v, (str, int, float, bool)):
            clean[k.strip()] = v
    return clean


def parse_and_validate_hypotheses(
    raw_text: str,
    *,
    allowed_item_ids: set[str],
    default_target: str | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse agent output and drop any ungrounded or hallucinated proposals."""
    items = _extract_json_array(raw_text)
    now_iso = _utc_now_iso()
    valid: list[dict[str, Any]] = []
    warnings: list[str] = []

    for idx, entry in enumerate(items[:10]):
        if not isinstance(entry, dict):
            warnings.append(f"Skipped entry #{idx + 1}: not a JSON object.")
            continue
        title = str(entry.get("title") or "").strip()
        rationale = str(entry.get("rationale") or "").strip()
        if not title or not rationale:
            warnings.append(f"Skipped entry #{idx + 1}: missing title or rationale.")
            continue

        spec = entry.get("probe_spec")
        if not isinstance(spec, dict):
            warnings.append(f"Skipped '{title}': missing probe_spec object.")
            continue
        item_id = str(spec.get("item_id") or "").strip()
        if not item_id or item_id not in allowed_item_ids:
            warnings.append(f"Skipped '{title}': unknown arsenal item_id '{item_id}'.")
            continue

        target = str(spec.get("target") or default_target or "").strip()
        if not target:
            warnings.append(f"Skipped '{title}': missing target.")
            continue

        raw_refs = entry.get("evidence_refs")
        refs = (
            [str(r).strip() for r in raw_refs if str(r).strip()][:10]
            if isinstance(raw_refs, list)
            else []
        )

        digest = hashlib.sha256(f"{title}|{item_id}|{target}".encode("utf-8")).hexdigest()[:10]
        valid.append({
            "id": f"HYP-{digest}",
            "title": title[:160],
            "rationale": rationale[:600],
            "evidence_refs": refs,
            "probe_spec": {
                "item_id": item_id,
                "target": target,
                "args": _sanitize_args(spec.get("args")),
            },
            "status": "proposed",
            "created_at": now_iso,
            "dispatched_at": None,
            "last_run": None,
        })
        if len(valid) >= 5:
            break

    return valid, warnings


def load_hypotheses_store(path: Path = config.HYPOTHESES_FILE) -> dict[str, Any]:
    empty: dict[str, Any] = {
        "generated_at": None,
        "agent": None,
        "elapsed_s": None,
        "context_packet": None,
        "hypotheses": [],
    }
    if not path.exists():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty
    if not isinstance(data, dict):
        return empty
    return {
        **empty,
        **data,
        "hypotheses": data.get("hypotheses") if isinstance(data.get("hypotheses"), list) else [],
    }


def save_hypotheses_store(data: dict[str, Any], path: Path = config.HYPOTHESES_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def find_hypothesis(hypothesis_id: str, path: Path = config.HYPOTHESES_FILE) -> dict[str, Any] | None:
    store = load_hypotheses_store(path)
    for hyp in store["hypotheses"]:
        if isinstance(hyp, dict) and hyp.get("id") == hypothesis_id:
            return hyp
    return None


def update_hypothesis_status(
    hypothesis_id: str,
    *,
    status: str,
    dispatched_at: str | None = None,
    last_run: dict[str, Any] | None = None,
    path: Path = config.HYPOTHESES_FILE,
) -> dict[str, Any] | None:
    store = load_hypotheses_store(path)
    updated: dict[str, Any] | None = None
    for hyp in store["hypotheses"]:
        if isinstance(hyp, dict) and hyp.get("id") == hypothesis_id:
            hyp["status"] = status
            if dispatched_at is not None:
                hyp["dispatched_at"] = dispatched_at
            if last_run is not None:
                hyp["last_run"] = last_run
            updated = hyp
            break
    if updated is not None:
        save_hypotheses_store(store, path)
    return updated


def generate_hypotheses(
    *,
    target: str | None = None,
    agent: str | None = None,
    timeout_s: int | None = None,
    hypotheses_path: Path = config.HYPOTHESES_FILE,
    scope_path: Path = config.SCOPE_FILE,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    tool_events_path: Path = config.TOOL_EVENTS_FILE,
    candidates_dir: Path = config.CANDIDATES_DIR,
    probe_state_path: Path = config.PROBE_STATE_FILE,
    default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    live_dir: Path = config.ARSENAL_LIVE_DIR,
) -> dict[str, Any]:
    """Generate, validate, and persist grounded hypotheses via the local AI CLI."""
    packet = build_hypothesis_context_packet(
        target=target,
        scope_path=scope_path,
        ledger_path=ledger_path,
        tool_events_path=tool_events_path,
        candidates_dir=candidates_dir,
        probe_state_path=probe_state_path,
        default_dir=default_dir,
        live_dir=live_dir,
    )
    user_prompt = (
        "Generate 1 to 5 grounded, testable follow-up hypotheses from this Frugal "
        "evidence context packet:\n\n"
        + json.dumps(packet, indent=2)
    )
    res = agent_bridge.invoke_local_agent(
        HYPOTHESIS_SYSTEM_PROMPT,
        user_prompt,
        agent=agent,
        timeout_s=timeout_s,
    )
    if not res.ok:
        return {
            "ok": False,
            "error": res.error or "Local AI agent failed.",
            "agent": res.agent,
            "elapsed_s": res.elapsed_s,
            "context_packet": packet,
            "hypotheses": [],
            "warnings": [],
        }

    allowed_ids = {str(a["id"]) for a in packet["available_arsenal"] if a.get("id")}
    try:
        hypotheses, warnings = parse_and_validate_hypotheses(
            res.text,
            allowed_item_ids=allowed_ids,
            default_target=packet.get("target"),
        )
    except ValueError as exc:
        return {
            "ok": False,
            "error": str(exc),
            "agent": res.agent,
            "elapsed_s": res.elapsed_s,
            "context_packet": packet,
            "hypotheses": [],
            "warnings": [],
        }

    if not hypotheses:
        detail = "; ".join(warnings) if warnings else "no valid entries"
        return {
            "ok": False,
            "error": f"Agent output contained no valid grounded hypotheses ({detail}).",
            "agent": res.agent,
            "elapsed_s": res.elapsed_s,
            "context_packet": packet,
            "hypotheses": [],
            "warnings": warnings,
        }

    record = {
        "generated_at": _utc_now_iso(),
        "agent": res.agent,
        "elapsed_s": res.elapsed_s,
        "context_packet": packet,
        "hypotheses": hypotheses,
    }
    save_hypotheses_store(record, hypotheses_path)
    return {
        "ok": True,
        "error": None,
        "agent": res.agent,
        "elapsed_s": res.elapsed_s,
        "generated_at": record["generated_at"],
        "context_packet": packet,
        "hypotheses": hypotheses,
        "warnings": warnings,
    }
