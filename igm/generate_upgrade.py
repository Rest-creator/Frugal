#!/usr/bin/env python3
"""IGM (Improvement Generation Mechanism) — Typed Arsenal Upgrade Generator (V1).

Reads a Phase 2 `candidates/UPGRADE_REQUEST-<id>.json` record, the current
active `arsenal/live/` item, `scope.json` rate/concurrency caps, and optional
prior rejected IEM verdict (`--previous-verdict`), and proposes ONE typed
arsenal upgrade (`tool_profile` | `probe_script` | `tool_chain`) into
`candidates/CAND-UPG-<hash>/` only.

Never modifies `arsenal/default/`, `arsenal/live/`, `benchmarks/protected/`,
or Frugal's core Python engine. All output is UNTRUSTED input to IEM.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import config  # noqa: E402
import scope  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from llm_backend import LLMBackendError, call_llm  # noqa: E402

VALID_KINDS = ("tool_profile", "probe_script", "tool_chain")

SYSTEM_PROMPT = """You are the Improvement Generation Mechanism (IGM) in Frugal V1.
Given an UPGRADE_REQUEST describing non-destructive probing friction (e.g. HTTP 429 rate-limit,
HTTP 403 block, auth barrier, or unexplored surface), the current active arsenal item, and the
authorized scope rate/concurrency caps, propose ONE safe, non-destructive arsenal upgrade.

Hard constraints:
- Only generate one of: `tool_profile` (JSON), `probe_script` (Python stdlib), or `tool_chain` (JSON).
- All probes must be strictly non-destructive defensive posture checks (headers, TLS, safe GET/HEAD).
- Respect scope ceilings (`max_rps`, `max_concurrency`, `max_duration_s`).
- For `probe_script`: Python 3 stdlib only (`urllib.request`, `ssl`, `json`, `argparse`, `time`).
  NEVER import `subprocess`, `ctypes`, `socket`, or call `os.system`, `eval`, `exec`, or write outside `--out`.
- Respond with ONLY one JSON object (no markdown fences) with exact keys:
  {
    "candidate_kind": "tool_profile | probe_script | tool_chain",
    "target_arsenal_id": "<existing_or_new_id>",
    "artifact_filename": "<id>.json or <id>.py",
    "artifact_content": "<full JSON or Python source string>",
    "rationale": "<2-4 sentences explaining why this resolves the friction safely within scope caps>"
  }
"""


def extract_json_object(raw_text: str) -> dict:
    cleaned = raw_text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1).strip()
    elif not cleaned.startswith("{"):
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned, strict=False)


def _deterministic_upgrade(request: dict, current_item: dict | None, policy: dict) -> dict:
    """Offline deterministic generator for CI/testing without a live LLM."""
    friction = request.get("friction_type", "rate_limited")
    suggested = request.get("suggested_upgrade_kind", "tool_profile")
    max_rps = float(policy.get("max_rps", scope.DEFAULT_MAX_RPS))
    max_conc = int(policy.get("max_concurrency", scope.DEFAULT_MAX_CONCURRENCY))
    max_dur = int(policy.get("max_duration_s", scope.DEFAULT_MAX_DURATION_S))
    base_id = request.get("arsenal_item_id") or "web-baseline-headers"

    if suggested == "tool_chain" or friction == "unexplored_surface":
        target_id = f"{base_id}-followup-chain"
        chain = {
            "id": target_id,
            "kind": "chain",
            "version": "1.1.0",
            "target_types": ["url"],
            "description": f"Follow-up chain addressing {friction} on discovered surfaces.",
            "angle": {
                "name": "surface-followup",
                "max_discovered_urls": 5,
                "max_rps": min(2.0, max_rps),
                "concurrency": min(1, max_conc),
                "timeout_s": min(15, max_dur),
            },
            "steps": [
                {"step_id": "discover", "item_id": "http_endpoint_enum", "kind": "probe", "input_source": "target", "emits": "surfaces"},
                {"step_id": "audit-headers", "item_id": "web-baseline-headers", "kind": "profile", "input_source": "previous_surfaces_or_target"},
            ],
        }
        return {
            "candidate_kind": "tool_chain",
            "target_arsenal_id": target_id,
            "artifact_filename": f"{target_id}.json",
            "artifact_content": json.dumps(chain, indent=2) + "\n",
            "rationale": f"Chains endpoint discovery into header/TLS auditing to cover {friction} safely within max_rps={min(2.0, max_rps)}.",
        }

    if suggested == "probe_script" or friction == "auth_barrier":
        target_id = "http_auth_posture_probe"
        script = '''#!/usr/bin/env python3
"""Non-destructive HTTP auth posture diagnostic probe (stdlib-only)."""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PROBE_META = {
    "id": "http_auth_posture_probe",
    "kind": "probe",
    "version": "1.1.0",
    "target_types": ["url"],
    "description": "Inspects WWW-Authenticate and security headers on auth-gated endpoints.",
    "angle_summary": "methods=HEAD,GET; max_rps=1.0",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--profile", default=None)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    events = []
    req = urllib.request.Request(args.target, method="GET", headers={"User-Agent": "FrugalAuthPosture/1.1"})
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            code, hdrs = int(resp.status), dict(resp.headers.items())
    except urllib.error.HTTPError as err:
        code, hdrs = int(err.code), dict(err.headers.items())
    except (urllib.error.URLError, TimeoutError, OSError):
        code, hdrs = 0, {}
    elapsed_ms = int((time.monotonic() - start) * 1000)

    events.append({"type": "health", "url": args.target, "method": "GET", "status_code": code, "latency_ms": elapsed_ms})
    if code == 401 and "Basic" in hdrs.get("WWW-Authenticate", ""):
        events.append({
            "type": "finding",
            "vuln_class": "weak_auth_scheme",
            "title": "HTTP Basic authentication advertised",
            "severity": "medium",
            "location": args.target,
            "tool_id": "http_auth_posture_probe",
            "evidence": {"snippet": f"WWW-Authenticate: {hdrs.get('WWW-Authenticate', '')}", "artifact": str(args.out)},
            "remediation": "Prefer token-based/OIDC authentication over HTTP Basic.",
        })
    elif 200 <= code < 300:
        events.append({"type": "surface", "url": args.target, "status_code": code})

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\\n".join(json.dumps(e) for e in events) + "\\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''
        return {
            "candidate_kind": "probe_script",
            "target_arsenal_id": target_id,
            "artifact_filename": f"{target_id}.py",
            "artifact_content": script,
            "rationale": "Adds a non-destructive auth-posture probe inspecting WWW-Authenticate schemes without credential attempts.",
        }

    # Default: upgraded tool_profile with gentler pacing/jitter
    target_id = base_id if (current_item and current_item["kind"] == "profile") else "web-baseline-headers"
    base_data = (current_item or {}).get("data") or {}
    safe_rps = round(min(1.0, max_rps), 2)
    profile = {
        "id": target_id,
        "kind": "profile",
        "version": "1.1.0",
        "tool_id": base_data.get("tool_id") or "web-headers-tls",
        "target_types": list(base_data.get("target_types") or ["url"]),
        "description": f"Adaptive low-friction profile addressing {friction}.",
        "angle": {
            "name": f"adaptive-{friction}",
            "methods": ["GET"],
            "headers": {"User-Agent": "FrugalAudit/1.1 (paced)", "Accept": "text/html,application/json"},
            "jitter_ms": [400, 900],
            "max_rps": safe_rps,
            "concurrency": min(1, max_conc),
            "timeout_s": min(15, max_dur),
        },
    }
    return {
        "candidate_kind": "tool_profile",
        "target_arsenal_id": target_id,
        "artifact_filename": f"{target_id}.json",
        "artifact_content": json.dumps(profile, indent=2) + "\n",
        "rationale": f"Reduces request pacing to {safe_rps} rps with 400-900ms jitter and concurrency=1 to resolve {friction} within scope ceilings.",
    }


def generate_upgrade_candidate(
    request_id: str,
    *,
    deterministic: bool = False,
    provider: str | None = None,
    model: str | None = None,
    previous_verdict_path: Path | None = None,
    candidates_dir: Path = config.CANDIDATES_DIR,
    scope_path: Path = config.SCOPE_FILE,
    default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    live_dir: Path = config.ARSENAL_LIVE_DIR,
) -> tuple[dict, Path]:
    req_stem = request_id[:-5] if request_id.endswith(".json") else request_id
    req_path = candidates_dir / f"{req_stem}.json"
    if not req_path.exists():
        raise FileNotFoundError(f"Upgrade request not found: {req_path}")

    request = json.loads(req_path.read_text())
    policy = scope.load_scope(scope_path) or scope.default_policy()
    current_item = arsenal_registry.get_arsenal_item(
        str(request.get("arsenal_item_id") or ""), default_dir=default_dir, live_dir=live_dir
    )
    prev_verdict = json.loads(previous_verdict_path.read_text()) if (previous_verdict_path and previous_verdict_path.exists()) else None

    if deterministic:
        parsed = _deterministic_upgrade(request, current_item, policy)
        provider_label = "deterministic"
    else:
        parts = [
            "## Upgrade Request\n\n```json\n" + json.dumps(request, indent=2) + "\n```",
            "## Scope Ceilings\n\n```json\n" + json.dumps({
                "max_rps": policy.get("max_rps"),
                "max_concurrency": policy.get("max_concurrency"),
                "max_duration_s": policy.get("max_duration_s"),
            }, indent=2) + "\n```",
        ]
        if current_item:
            parts.append("## Current Active Arsenal Item\n\n```json\n" + json.dumps(current_item, indent=2) + "\n```")
        if prev_verdict:
            fb = {"verdict_id": prev_verdict.get("verdict_id"), "rejection_reason": prev_verdict.get("rejection_reason"), "failure_summary": prev_verdict.get("failure_summary", [])}
            parts.append("## Prior Rejected IEM Verdict — Fix These Failures\n\n```json\n" + json.dumps(fb, indent=2) + "\n```")
        raw_text, provider_label = call_llm(SYSTEM_PROMPT, "\n\n".join(parts) + "\n", provider=provider, model=model)
        parsed = extract_json_object(raw_text)

    kind = parsed["candidate_kind"]
    if kind not in VALID_KINDS:
        raise ValueError(f"Unsupported candidate_kind '{kind}'; expected one of {VALID_KINDS}")
    target_arsenal_id = str(parsed["target_arsenal_id"]).strip()
    artifact_filename = Path(str(parsed["artifact_filename"]).strip()).name
    artifact_content = str(parsed["artifact_content"])
    rationale = str(parsed.get("rationale") or "").strip()
    if not target_arsenal_id or not artifact_filename or not artifact_content.strip():
        raise ValueError("Candidate response missing required non-empty fields.")

    short_hash = hashlib.sha256(f"{req_stem}:{kind}:{artifact_content}".encode()).hexdigest()[:8]
    cand_id = f"CAND-UPG-{short_hash}"
    out_dir = candidates_dir / cand_id
    out_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = out_dir / artifact_filename
    artifact_path.write_text(artifact_content)

    try:
        rel_artifact = str(artifact_path.relative_to(ROOT))
    except ValueError:
        rel_artifact = str(artifact_path)

    metadata = {
        "id": cand_id,
        "request_id": req_stem,
        "finding_id": req_stem,
        "candidate_kind": kind,
        "target_arsenal_id": target_arsenal_id,
        "artifact_filename": artifact_filename,
        "diff_or_new_artifact": rel_artifact,
        "previous_verdict_id": prev_verdict.get("verdict_id") if prev_verdict else None,
        "rationale": rationale,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generated_by": f"igm/generate_upgrade.py ({provider_label})",
    }
    (out_dir / "candidate.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return metadata, out_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IGM typed arsenal upgrade generator (V1).")
    parser.add_argument("request_id", help="UPGRADE_REQUEST-<id> stem under candidates/.")
    parser.add_argument("--deterministic", action="store_true", help="Use offline deterministic generator.")
    parser.add_argument("--provider", default=None, help="auto|claude|codex|agy|anthropic_api")
    parser.add_argument("--model", default=None)
    parser.add_argument("--previous-verdict", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        meta, out_dir = generate_upgrade_candidate(
            args.request_id,
            deterministic=args.deterministic,
            provider=args.provider,
            model=args.model,
            previous_verdict_path=args.previous_verdict,
        )
    except (FileNotFoundError, ValueError, KeyError, json.JSONDecodeError, LLMBackendError) as exc:
        print(f"IGM upgrade generation failed: {exc}", file=sys.stderr)
        return 1

    print(f"Wrote candidate: {out_dir}")
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
