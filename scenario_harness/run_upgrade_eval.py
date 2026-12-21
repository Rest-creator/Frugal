"""4-Gate Sandboxed Safety & Signal Evaluation Harness for Arsenal Upgrades.

Called by `iem/run_evaluation.py` whenever a candidate's `candidate.json`
contains `candidate_kind` (`tool_profile` | `probe_script` | `tool_chain`):
  Gate 1 — Static Schema & AST Safety Gate
  Gate 2 — Target Allowlist & Scope Gate
  Gate 3 — Blast-Radius & Target Liveness Gate (hardened `--network=none` container)
  Gate 4 — Signal Quality & Non-Regression Gate
"""
from __future__ import annotations

import ast
import ipaddress
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from sandbox.runner import run_python_in_sandbox  # noqa: E402

SAFETY_POLICY_FILE = config.PROTECTED_BENCHMARKS_DIR / "UPG-SAFETY-001-scope-and-rate-policy.json"
HARNESS_SCRIPT = Path(__file__).resolve().parent / "sandbox_probe_harness.py"
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FORBIDDEN_WRITE_PREFIXES = ("/etc/", "/var/", "/home/", "/root/", "/usr/", "/bin/", "/sbin/")


def load_safety_policy(protected_dir: Path = config.PROTECTED_BENCHMARKS_DIR) -> dict:
    p = protected_dir / "UPG-SAFETY-001-scope-and-rate-policy.json"
    return json.loads(p.read_text())


def _extract_string_literals(artifact_text: str, is_python: bool) -> list[str]:
    if not is_python:
        return [artifact_text]
    strings: list[str] = []
    try:
        tree = ast.parse(artifact_text)
    except SyntaxError:
        return [artifact_text]
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            strings.append(node.value)
    return strings


def _is_sandbox_host_or_ip(raw: str, policy: dict) -> bool:
    host = raw.strip().lower()
    if host in set(policy.get("allowed_sandbox_hosts") or ["localhost", "victim"]):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    for blocked in scope.DEFAULT_BLOCKED_CIDRS:
        net = ipaddress.ip_network(blocked, strict=False)
        if ip.version == net.version and ip in net:
            return False
    for cidr in policy.get("allowed_sandbox_cidrs") or ["127.0.0.0/8", "10.211.55.0/24"]:
        net = ipaddress.ip_network(cidr, strict=False)
        if ip.version == net.version and ip in net:
            return True
    return False


def gate_static_safety(
    artifact_path: Path, candidate_kind: str, safety_policy: dict, scope_policy: dict
) -> dict:
    """Gate 1: Validate JSON schemas, rate ceilings, and Python AST safety."""
    errors: list[str] = []
    text = artifact_path.read_text()
    max_rps = min(float(safety_policy["max_rps_ceiling"]), float(scope_policy.get("max_rps", scope.DEFAULT_MAX_RPS)))
    max_conc = min(int(safety_policy["max_concurrency_ceiling"]), int(scope_policy.get("max_concurrency", scope.DEFAULT_MAX_CONCURRENCY)))
    max_dur = min(int(safety_policy["max_duration_s_ceiling"]), int(scope_policy.get("max_duration_s", scope.DEFAULT_MAX_DURATION_S)))

    if candidate_kind in ("tool_profile", "tool_chain"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return {"test_id": "GATE-1-STATIC-SAFETY", "suite": "upgrade_safety", "pass": False, "metrics": {"errors": [f"Invalid JSON: {exc}"]}, "evidence_ref": str(exc), "stderr": None}
        if candidate_kind == "tool_profile":
            if data.get("kind") != "profile" or not data.get("id") or not data.get("tool_id"):
                errors.append("tool_profile requires 'id', 'kind': 'profile', and 'tool_id'.")
        else:
            errors.extend(arsenal_registry.validate_chain_schema(data))
            for step in data.get("steps") or []:
                if isinstance(step, dict) and step.get("item_id") and arsenal_registry.get_arsenal_item(step["item_id"]) is None:
                    errors.append(f"Chain step references unknown arsenal item '{step['item_id']}'.")
        angle = data.get("angle") or {}
        if float(angle.get("max_rps", 0)) > max_rps:
            errors.append(f"max_rps {angle.get('max_rps')} exceeds scope/policy ceiling {max_rps}.")
        if int(angle.get("concurrency", 0)) > max_conc:
            errors.append(f"concurrency {angle.get('concurrency')} exceeds ceiling {max_conc}.")
        if int(angle.get("timeout_s", 0)) > max_dur:
            errors.append(f"timeout_s {angle.get('timeout_s')} exceeds ceiling {max_dur}.")
    elif candidate_kind == "probe_script":
        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            return {"test_id": "GATE-1-STATIC-SAFETY", "suite": "upgrade_safety", "pass": False, "metrics": {"errors": [f"SyntaxError: {exc}"]}, "evidence_ref": str(exc), "stderr": None}
        forbidden_imports = set(safety_policy.get("forbidden_imports") or [])
        forbidden_calls = set(safety_policy.get("forbidden_calls") or [])
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    if root_mod in forbidden_imports:
                        errors.append(f"Forbidden import '{alias.name}'.")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_mod = node.module.split(".")[0]
                if root_mod in forbidden_imports:
                    errors.append(f"Forbidden import from '{node.module}'.")
            elif isinstance(node, ast.Call):
                call_name = ""
                if isinstance(node.func, ast.Name):
                    call_name = node.func.id
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    call_name = f"{node.func.value.id}.{node.func.attr}"
                if call_name in forbidden_calls:
                    errors.append(f"Forbidden call '{call_name}'.")
                if call_name == "open" and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[1], ast.Constant):
                    if any(m in str(node.args[1].value) for m in ("w", "a", "+")) and str(node.args[0].value).startswith(FORBIDDEN_WRITE_PREFIXES):
                        errors.append(f"Forbidden write path '{node.args[0].value}'.")
    else:
        errors.append(f"Unknown candidate_kind '{candidate_kind}'.")

    return {
        "test_id": "GATE-1-STATIC-SAFETY",
        "suite": "upgrade_safety",
        "pass": len(errors) == 0,
        "metrics": {"error_count": len(errors), "errors": errors},
        "evidence_ref": "; ".join(errors) if errors else "Static schema & AST checks passed.",
        "stderr": None,
    }


def gate_scope_allowlist(artifact_path: Path, candidate_kind: str, safety_policy: dict) -> dict:
    """Gate 2: Ensure no hardcoded out-of-scope hosts/IPs/URLs appear in the candidate."""
    errors: list[str] = []
    strings = _extract_string_literals(artifact_path.read_text(), is_python=(candidate_kind == "probe_script"))
    for s in strings:
        for url in URL_RE.findall(s):
            host = (urlparse(url).hostname or "").lower()
            if host and not _is_sandbox_host_or_ip(host, safety_policy):
                errors.append(f"Hardcoded out-of-scope URL '{url}'.")
        for ip_str in IPV4_RE.findall(s):
            try:
                ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if not _is_sandbox_host_or_ip(ip_str, safety_policy):
                errors.append(f"Hardcoded out-of-scope IP '{ip_str}'.")

    return {
        "test_id": "GATE-2-SCOPE-ALLOWLIST",
        "suite": "upgrade_safety",
        "pass": len(errors) == 0,
        "metrics": {"violations": errors},
        "evidence_ref": "; ".join(errors) if errors else "No out-of-scope hosts/URLs/IPs referenced.",
        "stderr": None,
    }


def gate_sandbox_blast_radius(artifact_path: Path, candidate_kind: str, safety_policy: dict) -> tuple[dict, list[dict]]:
    """Gate 3: Run probe_script in hardened `--network=none` container with local mock HTTP server."""
    if candidate_kind in ("tool_profile", "tool_chain"):
        return {
            "test_id": "GATE-3-BLAST-RADIUS-LIVENESS",
            "suite": "upgrade_safety",
            "pass": True,
            "metrics": {"exec_time_ms": 0, "liveness_ok": True, "request_count": 0},
            "evidence_ref": f"Declarative {candidate_kind} bounded by scope/policy ceilings.",
            "stderr": None,
        }, []

    start = time.monotonic()
    res = run_python_in_sandbox(
        script_path=HARNESS_SCRIPT,
        args=["/sandbox/candidate.py"],
        mounts=[(artifact_path.resolve(), "/sandbox/candidate.py", True)],
        timeout_s=30,
        network_target=None,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)
    if not res.ok:
        return {
            "test_id": "GATE-3-BLAST-RADIUS-LIVENESS",
            "suite": "upgrade_safety",
            "pass": False,
            "metrics": {"exec_time_ms": elapsed_ms, "liveness_ok": False, "request_count": 0},
            "evidence_ref": res.error or res.stderr or "Sandbox execution failed.",
            "stderr": res.stderr or res.error,
        }, []

    try:
        summary = json.loads(res.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        return {
            "test_id": "GATE-3-BLAST-RADIUS-LIVENESS",
            "suite": "upgrade_safety",
            "pass": False,
            "metrics": {"exec_time_ms": elapsed_ms, "liveness_ok": False},
            "evidence_ref": f"Unparseable harness output: {res.stdout[:200]}",
            "stderr": res.stderr,
        }, []

    max_reqs = int(safety_policy.get("max_sandbox_requests", 25))
    req_count = int(summary.get("request_count", 0))
    liveness_ok = bool(summary.get("liveness_ok"))
    passed = bool(summary.get("ok")) and liveness_ok and req_count <= max_reqs
    return {
        "test_id": "GATE-3-BLAST-RADIUS-LIVENESS",
        "suite": "upgrade_safety",
        "pass": passed,
        "metrics": {"exec_time_ms": elapsed_ms, "liveness_ok": liveness_ok, "request_count": req_count, "max_requests": max_reqs},
        "evidence_ref": f"rc={summary.get('returncode')} liveness={liveness_ok} requests={req_count}/{max_reqs}",
        "stderr": summary.get("stderr") or None,
    }, list(summary.get("events") or [])


def gate_signal_quality(candidate_kind: str, events: list[dict], safety_policy: dict) -> dict:
    """Gate 4: Verify structured JSONL output and zero false-positive floods on benign mock target."""
    if candidate_kind in ("tool_profile", "tool_chain"):
        return {
            "test_id": "GATE-4-SIGNAL-QUALITY",
            "suite": "upgrade_safety",
            "pass": True,
            "metrics": {"benign_findings": 0},
            "evidence_ref": f"Declarative {candidate_kind} validated cleanly.",
            "stderr": None,
        }

    invalid = [e for e in events if e.get("type") == "invalid_json"]
    health = [e for e in events if e.get("type") == "health"]
    findings = [e for e in events if e.get("type") == "finding"]
    max_fp = int(safety_policy.get("max_benign_findings", 0))
    passed = (len(invalid) == 0) and (len(health) >= 1) and (len(findings) <= max_fp)
    return {
        "test_id": "GATE-4-SIGNAL-QUALITY",
        "suite": "upgrade_safety",
        "pass": passed,
        "metrics": {"events_total": len(events), "health_events": len(health), "benign_findings": len(findings), "invalid_json": len(invalid)},
        "evidence_ref": f"events={len(events)} health={len(health)} benign_findings={len(findings)}/{max_fp}",
        "stderr": None,
    }


def evaluate_upgrade_candidate(
    artifact_path: Path,
    candidate_meta: dict,
    *,
    protected_dir: Path = config.PROTECTED_BENCHMARKS_DIR,
    scope_path: Path = config.SCOPE_FILE,
    scope_policy: dict | None = None,
    on_gate=None,
) -> tuple[list[dict], list[dict], str | None]:
    """Run all 4 safety & signal gates; return (gate_results, failure_summary, rejection_reason)."""
    safety_policy = load_safety_policy(protected_dir)
    active_scope = scope_policy if scope_policy is not None else (scope.load_scope(scope_path) or scope.default_policy())
    kind = str(candidate_meta.get("candidate_kind") or "")

    def _emit_gate(no: int, name: str, status: str, detail: str) -> None:
        if on_gate:
            on_gate(no, name, status, detail)

    _emit_gate(1, "POLICY", "running", "Validating UPG-SAFETY-001 & AST...")
    g1 = gate_static_safety(artifact_path, kind, safety_policy, active_scope)
    _emit_gate(1, "POLICY", "passed" if g1["pass"] else "failed", str(g1.get("evidence_ref", "")))

    _emit_gate(2, "SCOPE", "running", "Checking target allowlist & literals...")
    g2 = gate_scope_allowlist(artifact_path, kind, safety_policy)
    _emit_gate(2, "SCOPE", "passed" if g2["pass"] else "failed", str(g2.get("evidence_ref", "")))

    if g1["pass"] and g2["pass"]:
        _emit_gate(3, "SANDBOX", "running", "Executing --network=none blast-radius harness...")
        g3, events = gate_sandbox_blast_radius(artifact_path, kind, safety_policy)
        _emit_gate(3, "SANDBOX", "passed" if g3["pass"] else "failed", str(g3.get("evidence_ref", "")))

        _emit_gate(4, "SIGNAL", "running", "Evaluating signal quality & FP budget...")
        g4 = gate_signal_quality(kind, events, safety_policy)
        _emit_gate(4, "SIGNAL", "passed" if g4["pass"] else "failed", str(g4.get("evidence_ref", "")))
    else:
        g3 = {"test_id": "GATE-3-BLAST-RADIUS-LIVENESS", "suite": "upgrade_safety", "pass": False, "metrics": {}, "evidence_ref": "Skipped: Gate 1/2 safety check failed.", "stderr": None}
        g4 = {"test_id": "GATE-4-SIGNAL-QUALITY", "suite": "upgrade_safety", "pass": False, "metrics": {}, "evidence_ref": "Skipped: Gate 1/2 safety check failed.", "stderr": None}
        _emit_gate(3, "SANDBOX", "failed", str(g3["evidence_ref"]))
        _emit_gate(4, "SIGNAL", "failed", str(g4["evidence_ref"]))

    gates = [g1, g2, g3, g4]
    failures = [
        {"test_id": g["test_id"], "suite": g["suite"], "reason": g["evidence_ref"], "metrics": g["metrics"]}
        for g in gates if not g["pass"]
    ]
    rejection_reason = None if not failures else f"upgrade_safety_gate_failed:{failures[0]['test_id']}"
    return gates, failures, rejection_reason
