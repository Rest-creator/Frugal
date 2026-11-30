#!/usr/bin/env python3
"""IGM (Improvement Generation Mechanism) — Multi-provider LLM generator (V2).

Reads a Finding + the currently live tool source (`live.py` if deployed per
ADR-008, else the pristine reference tool) + optional prior rejected IEM
verdict, calls the configured isolated LLM backend (`claude`, `codex`, `agy`,
`anthropic_api`, or `auto`), and writes ONLY into `candidates/<CAND-ID>/`.

Also emits `adaptive_test_proposal.json` when the finding references a prober
fixture so a human reviewer can promote the loophole into `benchmarks/adaptive/`
via `deploy_actor/approve_adaptive_test.py`.

All IGM output remains UNTRUSTED input to IEM (ARCHITECTURE.md §1).

Usage:
  python3 igm/generate_candidate_llm.py <finding_id> \
      [--provider auto|claude|codex|agy|anthropic_api] \
      [--model <model>] \
      [--previous-verdict <path-to-verdict.json>] \
      [--tool <reference-tool-path>]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm_backend import LLMBackendError, call_llm  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CANDIDATES_DIR = ROOT / "candidates"
DEFAULT_REFERENCE_TOOL = ROOT / "lab" / "tools" / "baseline-ssh-detector" / "detect.py"

SYSTEM_PROMPT = """You are the Improvement Generation Mechanism (IGM) in Frugal, an \
AI-driven cybersecurity defence system. You are given a Finding describing a \
detection loophole or false-positive issue in an existing security tool, along \
with the tool's current source code (and optionally a prior rejected IEM \
evaluation verdict explaining why your previous attempt failed).

Your job is to propose ONE improved version of the tool that closes the loophole.

Hard constraints:
- Preserve the tool's exact command-line contract: `python3 <script> <target_path> \
[threshold]`, defaulting threshold appropriately if omitted, and exiting 0 on success.
- Do NOT remove or weaken any existing detection capability the current tool \
already has — only add to or refine it.
- Do NOT over-alert on benign/safe inputs (e.g. normal logins with 1-2 typos, \
placeholder `.env.example` values, safe Python calls like `yaml.safe_load`, \
or properly hardened HTTP headers must NOT print "ALERT:").
- Print a line containing the literal substring "ALERT:" for each malicious or \
insecure condition flagged (this is how IEM and the Prober detect alerts).
- Use Python 3 standard library only (no third-party packages).
- You do NOT decide whether your proposal is accepted. An independent evaluator \
(IEM) will test it against protected and adaptive benchmarks.

Respond with ONLY a single JSON object (no markdown fences, no commentary \
outside the JSON) with exactly these keys:
{
  "detector_source": "<full, complete contents of the new detect.py file>",
  "rationale": "<2-4 sentences explaining the change and why it closes the finding>"
}
"""


def extract_json_object(raw_text: str) -> dict:
    """Parse JSON from model output, tolerating accidental markdown fences
    and literal newlines inside string values."""
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1).strip()
    elif not cleaned.startswith("{"):
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned, strict=False)


def resolve_tool_paths(finding_text: str, explicit_tool: Path | None = None) -> tuple[Path, Path]:
    """Return (reference_tool_path, active_source_to_read).

    Reads `live.py` if deployed so improvements stack recursively; always
    records `reference_tool_path` in candidate.json for deploy_actor.
    """
    reference = explicit_tool
    if reference is None:
        m = re.search(r"\*\*Source tool:\*\*\s*`([^`]+)`", finding_text)
        if m:
            candidate_ref = (ROOT / m.group(1).strip()).resolve()
            if candidate_ref.exists():
                reference = candidate_ref
    if reference is None:
        reference = DEFAULT_REFERENCE_TOOL
    reference = reference.resolve()

    live = reference.with_name("live.py")
    active = live if live.exists() else reference
    return reference, active


def build_user_prompt(
    finding_text: str,
    current_tool_source: str,
    source_label: str,
    previous_verdict: dict | None = None,
) -> str:
    parts = [
        "## Finding\n\n" + finding_text,
        f"## Current active tool source ({source_label})\n\n```python\n{current_tool_source}\n```",
    ]
    if previous_verdict:
        feedback = {
            "verdict_id": previous_verdict.get("verdict_id"),
            "rejection_reason": previous_verdict.get("rejection_reason"),
            "failure_summary": previous_verdict.get("failure_summary", []),
        }
        parts.append(
            "## Prior Attempt Rejected by IEM — Fix These Failures\n\n"
            "Your previous candidate failed independent evaluation. Study the exact "
            "failures below and correct them without introducing regressions:\n\n"
            f"```json\n{json.dumps(feedback, indent=2)}\n```"
        )
    return "\n\n".join(parts) + "\n"


def maybe_build_adaptive_proposal(finding_id: str, finding_text: str) -> dict | None:
    probe_m = re.search(r"\*\*Probe ID:\*\*\s*`([^`]+)`", finding_text)
    fixture_m = re.search(r"Fixture:\s*`([^`]+)`", finding_text)
    if not probe_m or not fixture_m:
        return None
    probe_id = probe_m.group(1).strip()
    fixture_ref = fixture_m.group(1).strip()
    must_alert = "**Type:** false_positive" not in finding_text
    return {
        "id": f"ADAPT-{probe_id}",
        "type": "adaptive_test_proposal",
        "finding_id": finding_id,
        "probe_id": probe_id,
        "fixture_log": fixture_ref,
        "threshold": 5,
        "expected": {"must_alert": must_alert},
        "description": f"Adaptive regression test proposed for {finding_id} ({probe_id}).",
        "note": "Requires human promotion via deploy_actor/approve_adaptive_test.py before IEM runs it.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IGM LLM-backed candidate generator (V2).")
    parser.add_argument("finding_id", help="Finding stem under candidates/ (e.g. FINDING-PROBE-003-password-spray)")
    parser.add_argument("--tool", type=Path, default=None, help="Explicit reference tool path")
    parser.add_argument("--provider", default=None, help="LLM provider: auto|claude|codex|agy|anthropic_api")
    parser.add_argument("--model", default=None, help="Optional model override")
    parser.add_argument("--previous-verdict", type=Path, default=None, help="Prior rejected IEM verdict JSON")
    args = parser.parse_args(argv)

    finding_path = CANDIDATES_DIR / f"{args.finding_id}.md"
    if not finding_path.exists():
        print(f"finding not found: {finding_path}")
        return 1

    finding_text = finding_path.read_text()
    reference_tool, active_tool = resolve_tool_paths(finding_text, explicit_tool=args.tool)
    current_tool_source = active_tool.read_text()

    previous_verdict = None
    if args.previous_verdict and args.previous_verdict.exists():
        previous_verdict = json.loads(args.previous_verdict.read_text())

    try:
        source_label = str(active_tool.relative_to(ROOT))
    except ValueError:
        source_label = str(active_tool)

    user_prompt = build_user_prompt(
        finding_text=finding_text,
        current_tool_source=current_tool_source,
        source_label=source_label,
        previous_verdict=previous_verdict,
    )

    try:
        response_text, provider_label = call_llm(
            SYSTEM_PROMPT,
            user_prompt,
            provider=args.provider,
            model=args.model,
        )
    except LLMBackendError as exc:
        print(f"IGM (LLM-backed) refused to produce a candidate: {exc}")
        return 1

    try:
        parsed = extract_json_object(response_text)
        detector_source = parsed["detector_source"]
        rationale = parsed["rationale"]
        if not isinstance(detector_source, str) or not detector_source.strip():
            raise ValueError("detector_source must be a non-empty string")
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"IGM (LLM-backed) produced an unparseable response, discarding it: {exc}")
        print("--- raw response ---")
        print(response_text[:2000])
        return 1

    short_hash = hashlib.sha256(detector_source.encode()).hexdigest()[:8]
    candidate_id = f"CAND-LLM-{short_hash}"
    out_dir = CANDIDATES_DIR / candidate_id
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "detect.py").write_text(detector_source)

    try:
        rel_target_tool = str(reference_tool.relative_to(ROOT))
    except ValueError:
        rel_target_tool = str(reference_tool)

    proposal = maybe_build_adaptive_proposal(args.finding_id, finding_text)
    proposal_rel = None
    if proposal is not None:
        proposal_path = out_dir / "adaptive_test_proposal.json"
        proposal_path.write_text(json.dumps(proposal, indent=2) + "\n")
        proposal_rel = f"candidates/{candidate_id}/adaptive_test_proposal.json"

    metadata = {
        "id": candidate_id,
        "finding_id": args.finding_id,
        "target_tool": rel_target_tool,
        "base_source_read": source_label,
        "diff_or_new_artifact": f"candidates/{candidate_id}/detect.py",
        "adaptive_test_proposal": proposal_rel,
        "previous_verdict_id": previous_verdict.get("verdict_id") if previous_verdict else None,
        "rationale": rationale,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generated_by": f"igm/generate_candidate_llm.py ({provider_label})",
    }
    (out_dir / "candidate.json").write_text(json.dumps(metadata, indent=2) + "\n")

    print(f"Wrote candidate: {out_dir}")
    print(json.dumps(metadata, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
