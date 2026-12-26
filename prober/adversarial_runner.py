"""Multi-Angle Adversarial Probe Executor & Friction Detector (Frugal V1).

Executes active `arsenal/live/` items (`profile`, `probe`, or `chain`) against
an authorized target inside Frugal's hardened sandbox, persists verified
exposures into `reporter/incident_ledger.py`, reconciles mitigated findings,
and emits deduplicated `candidates/UPGRADE_REQUEST-<hash>.json` records on
actionable friction or unexplored surfaces.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402
from arsenal import registry as arsenal_registry  # noqa: E402
from reporter import incident_ledger  # noqa: E402
from sandbox.runner import run_python_in_sandbox  # noqa: E402

VALID_FRICTION_TYPES = (
    "rate_limited",
    "waf_blocked",
    "auth_barrier",
    "unexplored_surface",
    "inconclusive_signal",
)


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _is_network_target(target: str) -> bool:
    return target.startswith(("http://", "https://")) or not Path(target).expanduser().exists()


def _clamp_angle_to_scope(angle: dict, policy: dict | None, *, is_network: bool = True) -> dict:
    clamped = dict(angle or {})
    if not policy:
        return clamped
    p_rps = float(policy.get("max_rps", scope.DEFAULT_MAX_RPS))
    p_conc = int(policy.get("max_concurrency", scope.DEFAULT_MAX_CONCURRENCY))
    p_dur = int(policy.get("max_duration_s", scope.DEFAULT_MAX_DURATION_S))
    clamped["max_rps"] = min(float(clamped.get("max_rps", p_rps)), p_rps)
    clamped["concurrency"] = min(int(clamped.get("concurrency", p_conc)), p_conc)
    # The duration cap exists to spare a *remote* target sustained load; a local
    # filesystem scan has no victim, so it keeps the profile's own budget (a 12 GB
    # monorepo cannot be scanned in the tight web-scan window).
    if is_network:
        clamped["max_duration_s"] = min(int(clamped.get("max_duration_s", p_dur)), p_dur)
    else:
        clamped["max_duration_s"] = int(clamped.get("max_duration_s", p_dur))
    return clamped


def emit_upgrade_request(
    *,
    target: str,
    arsenal_item_id: str,
    friction_type: str,
    evidence_summary: str,
    suggested_upgrade_kind: str = "tool_profile",
    candidates_dir: Path = config.CANDIDATES_DIR,
) -> tuple[dict, Path, str]:
    """Emit a deduplicated `candidates/UPGRADE_REQUEST-<hash>.json` record."""
    ftype = friction_type if friction_type in VALID_FRICTION_TYPES else "inconclusive_signal"
    key = f"{target}|{arsenal_item_id}|{ftype}|{suggested_upgrade_kind}".encode("utf-8")
    req_id = f"UPGRADE_REQUEST-{hashlib.sha256(key).hexdigest()[:12]}"
    out_path = candidates_dir / f"{req_id}.json"

    if out_path.exists():
        try:
            return json.loads(out_path.read_text()), out_path, "already_open"
        except (OSError, json.JSONDecodeError):
            pass

    record = {
        "request_id": req_id,
        "target": target,
        "arsenal_item_id": arsenal_item_id,
        "friction_type": ftype,
        "evidence_summary": evidence_summary[:500],
        "suggested_upgrade_kind": suggested_upgrade_kind,
        "observed_at": utc_now_iso(),
        "status": "open",
    }
    candidates_dir.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(record, indent=2) + "\n")
    return record, out_path, "emitted"


def _run_subprocess_streaming(
    cmd: list[str],
    *,
    cwd: str,
    timeout: int,
    on_line: Callable[[str, str], None] | None,
) -> subprocess.CompletedProcess:
    """`subprocess.run`-alike that also tails stdout/stderr live via `on_line`.

    Falls back to the plain blocking call when `on_line` is None, since that
    path is cheaper and already battle-tested. Raises `subprocess.TimeoutExpired`
    on timeout, matching `subprocess.run`'s contract so callers need no changes.
    """
    if on_line is None:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)

    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    out_lines: list[str] = []
    err_lines: list[str] = []

    def _pump(stream, stream_name: str, sink: list[str]) -> None:
        for line in iter(stream.readline, ""):
            sink.append(line)
            try:
                on_line(stream_name, line.rstrip("\n"))
            except Exception:
                pass
        stream.close()

    t_out = threading.Thread(target=_pump, args=(proc.stdout, "stdout", out_lines), daemon=True)
    t_err = threading.Thread(target=_pump, args=(proc.stderr, "stderr", err_lines), daemon=True)
    t_out.start()
    t_err.start()

    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        raise subprocess.TimeoutExpired(cmd, timeout, output="".join(out_lines), stderr="".join(err_lines))

    t_out.join(timeout=5)
    t_err.join(timeout=5)
    return subprocess.CompletedProcess(cmd, returncode, "".join(out_lines), "".join(err_lines))


def _parse_alert_lines(stdout: str, tool_id: str, target: str, angle: dict) -> list[dict]:
    findings: list[dict] = []
    for idx, line in enumerate(stdout.splitlines()):
        if "ALERT:" not in line:
            continue
        cleaned = line.split("ALERT:", 1)[1].strip()
        vuln_class = cleaned.split("]", 1)[0].lstrip("[").strip() if cleaned.startswith("[") and "]" in cleaned else tool_id
        sev = "high" if any(k in cleaned.lower() for k in ("critical", "cors", "secret", "key", "token")) else "medium"
        findings.append({
            "vuln_class": vuln_class,
            "title": cleaned[:160],
            "severity": sev,
            "location": target,
            "tool_id": tool_id,
            "angle": angle,
            "evidence": {"snippet": cleaned[:500], "artifact": None},
            "remediation": "",
            # 1-based position of this finding's own line within the tool's raw
            # stdout for this invocation — the same order `on_line` streamed it
            # in, so it lines up with the tool's recorded `tool_stdout` events
            # (see `raw_ref` on the fact_discovered telemetry in `_run_single`).
            "raw_line_no": idx + 1,
        })
    return findings


def _parse_surface_lines(stdout: str, tool_id: str) -> list[dict]:
    """Extract `SURFACE: <url>` discovery lines emitted by crawler/fuzzer wrappers."""
    surfaces: list[dict] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        if "SURFACE:" not in line:
            continue
        url = line.split("SURFACE:", 1)[1].strip()
        if not url or url in seen or not url.startswith(("http://", "https://")):
            continue
        seen.add(url)
        surfaces.append({"type": "surface", "url": url, "tool_id": tool_id})
    return surfaces


def _default_probe_executor(
    item: dict, target: str, angle: dict, *, scope_policy: dict | None, scope_path: Path,
    on_line: Callable[[str, str], None] | None = None,
) -> dict:
    script_path = Path(item["path"]).resolve()
    timeout_s = int(angle.get("max_duration_s", 60)) + 10
    with tempfile.TemporaryDirectory(prefix="frugal-probe-") as tmp:
        tmp_dir = Path(tmp)
        prof_file, out_dir = tmp_dir / "profile.json", tmp_dir / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        prof_file.write_text(json.dumps({"angle": angle}, indent=2))
        res = run_python_in_sandbox(
            script_path=script_path,
            args=["--target", target, "--profile", "/sandbox/profile.json", "--out", "/sandbox/out/events.jsonl"],
            mounts=[(prof_file, "/sandbox/profile.json", True), (out_dir, "/sandbox/out", False)],
            timeout_s=timeout_s,
            network_target=target if _is_network_target(target) else None,
            scope_policy=scope_policy,
            scope_path=scope_path,
            on_line=on_line,
        )
        events: list[dict] = []
        out_file = out_dir / "events.jsonl"
        if out_file.exists():
            for ln in out_file.read_text().splitlines():
                if ln.strip():
                    try:
                        events.append(json.loads(ln))
                    except json.JSONDecodeError:
                        continue
        return {
            "ok": res.ok and res.returncode == 0,
            "error": res.error or (res.stderr.strip() if res.returncode != 0 else None),
            "events": events,
            "tool_ids": [item["id"]],
        }


def _default_profile_executor(
    item: dict, target: str, angle: dict, *, scope_policy: dict | None, scope_path: Path,
    on_line: Callable[[str, str], None] | None = None,
) -> dict:
    if str(ROOT / "tools") not in sys.path:
        sys.path.insert(0, str(ROOT / "tools"))
    import registry as tools_registry  # noqa: E402

    data = item.get("data", {})
    tool_ids = [t for t in ([data.get("tool_id")] + list(data.get("secondary_tools") or [])) if t]
    events, errors, timeout_s = [], [], int(angle.get("max_duration_s", 60))

    for tid in tool_ids:
        tool = tools_registry.get_tool(tid)
        if tool is None:
            errors.append(f"Unknown tool_id '{tid}' in profile '{item['id']}'")
            continue
        exe_path, _kind = tool.resolve_executable_for_target(target, ROOT)
        cmd = [sys.executable, str(exe_path), target]
        if tid == "nuclei":
            angle_name = str(angle.get("angle_name") or angle.get("name") or "baseline-fast")
            tags = angle.get("tags") or []
            sev = angle.get("severity") or []
            req_to = int(angle.get("timeout_s") or 5)
            retries = int(angle.get("retries") or 1)
            max_dur = min(timeout_s, int(angle.get("max_duration_s") or 25))
            rl = max(1, int(round(float(angle.get("max_rps") or 2.0))))
            conc = max(1, int(angle.get("concurrency") or 2))
            cmd.extend([
                "--angle-name", angle_name,
                "--rate-limit", str(rl),
                "--concurrency", str(conc),
                "--timeout", str(req_to),
                "--retries", str(retries),
                "--max-duration", str(max_dur),
            ])
            if tags:
                cmd.extend(["--tags", ",".join(str(t) for t in tags)])
            if sev:
                cmd.extend(["--severity", ",".join(str(s) for s in sev)])
            if angle.get("shard_index") is not None:
                cmd.extend(["--shard-index", str(int(angle["shard_index"]))])
            proc_timeout = max_dur + 8
        elif tid in ("katana", "ffuf", "naabu", "testssl", "zap"):
            req_to = int(angle.get("timeout_s") or 5)
            default_dur = 60 if tid == "zap" else (45 if tid == "testssl" else 25)
            max_dur = min(timeout_s, int(angle.get("max_duration_s") or default_dur))
            rl = max(1, int(round(float(angle.get("max_rps") or 2.0))))
            conc = max(1, int(angle.get("concurrency") or 2))
            cmd.extend([
                "--rate-limit", str(rl),
                "--concurrency", str(conc),
                "--timeout", str(req_to),
                "--max-duration", str(max_dur),
            ])
            if tid == "katana" and angle.get("depth") is not None:
                cmd.extend(["--depth", str(int(angle["depth"]))])
            proc_timeout = max_dur + 12
        elif tid in ("gitleaks", "trivy", "semgrep", "grype", "checkov", "hadolint", "trufflehog"):
            proc_timeout = max(timeout_s, min(int(angle.get("max_duration_s") or 180), 240))
        else:
            proc_timeout = timeout_s

        line_cb = (lambda stream, line: on_line(tid, line)) if on_line else None
        try:
            proc = _run_subprocess_streaming(cmd, cwd=str(ROOT), timeout=proc_timeout, on_line=line_cb)
        except subprocess.TimeoutExpired as exc:
            partial_out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            partial_err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            partial_findings = _parse_alert_lines(partial_out, tid, target, angle)
            events.extend(_parse_surface_lines(partial_out, tid))
            events.extend({"type": "finding", **f} for f in partial_findings)
            stderr_tail = " ".join(partial_err.strip().splitlines()[-1:])[:180]
            msg = f"{tid} TIMEOUT after {proc_timeout}s ({len(partial_findings)} partial finding(s))"
            if stderr_tail:
                msg += f": {stderr_tail}"
            errors.append(msg)
            events.append({"type": "timeout", "tool_id": tid, "detail": msg, "partial_findings": len(partial_findings)})
            events.append({"type": "friction", "friction_type": "inconclusive_signal", "evidence_summary": msg, "suggested_upgrade_kind": "tool_profile"})
            continue
        except OSError as exc:
            errors.append(f"{tid}: {exc}")
            events.append({"type": "friction", "friction_type": "inconclusive_signal", "evidence_summary": f"{tid}: {exc}", "suggested_upgrade_kind": "tool_profile"})
            continue

        # Always capture any ALERT / SURFACE lines emitted even if exit code was 124 (timeout) or non-zero
        events.extend(_parse_surface_lines(proc.stdout, tid))
        parsed_findings = _parse_alert_lines(proc.stdout, tid, target, angle)
        events.extend({"type": "finding", **f} for f in parsed_findings)

        if proc.returncode == 124:
            err_msg = (proc.stderr or "").strip()[:300] or f"{tid} timed out ({len(parsed_findings)} partial finding(s))"
            errors.append(err_msg)
            events.append({"type": "timeout", "tool_id": tid, "detail": err_msg, "partial_findings": len(parsed_findings)})
            events.append({"type": "friction", "friction_type": "inconclusive_signal", "evidence_summary": f"{tid} on {target}: {err_msg}", "suggested_upgrade_kind": "tool_profile"})
            continue
        if proc.returncode == 3:
            err_msg = (proc.stderr or proc.stdout).strip()[:300]
            # Extract clean `docker pull <image>` hint if present
            hint = "docker pull projectdiscovery/nuclei:latest" if tid == "nuclei" else err_msg
            if "docker pull " in err_msg:
                idx = err_msg.index("docker pull ")
                hint = err_msg[idx:].split(")")[0].split("`")[0].strip()
            msg = f"{tid} MISSING_IMAGE — run: {hint}"
            errors.append(msg)
            events.append({"type": "missing_image", "tool_id": tid, "fix_hint": hint, "detail": msg})
            continue
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout).strip()[:300]
            errors.append(f"{tid} exited {proc.returncode}: {err_msg}")
            ftype = "rate_limited" if "429" in err_msg else ("waf_blocked" if "403" in err_msg else ("auth_barrier" if "401" in err_msg else "inconclusive_signal"))
            events.append({"type": "friction", "friction_type": ftype, "evidence_summary": f"{tid} on {target}: {err_msg}", "suggested_upgrade_kind": "tool_profile"})
            continue

    timed_out = any(e.get("type") == "timeout" for e in events)
    missing_ev = next((e for e in events if e.get("type") == "missing_image"), None)
    return {
        "ok": not errors,
        "timed_out": timed_out,
        "missing_image": missing_ev is not None,
        "fix_hint": missing_ev.get("fix_hint") if missing_ev else None,
        "error": "; ".join(errors) if errors else None,
        "events": events,
        "tool_ids": tool_ids,
    }


def execute_arsenal_item(
    item_id: str,
    target: str,
    *,
    angle_overrides: dict | None = None,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
    default_dir: Path = config.ARSENAL_DEFAULT_DIR,
    live_dir: Path = config.ARSENAL_LIVE_DIR,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    candidates_dir: Path = config.CANDIDATES_DIR,
    probe_executor: Callable | None = None,
    profile_executor: Callable | None = None,
    on_event: Callable[[str], None] | None = None,
    on_step: Callable[[str, str], None] | None = None,
    on_telemetry: Callable[[dict], None] | None = None,
    on_line: Callable[[str, str], None] | None = None,
    run_id: str | None = None,
    reconcile: bool = True,
    report_dir: Path | None = None,
    report_auto_write: bool | None = None,
    report_update_mode: str | None = None,
) -> dict:
    """Execute one arsenal profile, probe, or chain with scope, ledger, and friction handling."""
    active_policy = scope_policy if scope_policy is not None else scope.load_scope(scope_path)
    if _is_network_target(target):
        allowed, reason = scope.validate_target(target, policy=active_policy, scope_path=scope_path)
        if not allowed:
            return {
                "ok": False, "blocked": True, "error": f"SCOPE BLOCKED: {reason}",
                "item_id": item_id, "target": target,
                "incidents": {"created": [], "updated": [], "reopened": [], "total_incidents": 0},
                "mitigated": [], "upgrade_requests": [], "health_events": [], "surfaces": [],
            }

    item = arsenal_registry.get_arsenal_item(item_id, default_dir=default_dir, live_dir=live_dir)
    if item is None:
        return {"ok": False, "blocked": False, "error": f"Arsenal item not found: {item_id}", "item_id": item_id, "target": target}

    p_exec, f_exec = probe_executor or _default_probe_executor, profile_executor or _default_profile_executor
    all_events, discovered_surfaces, step_errors = [], [], []
    executed_tools: set[str] = set()

    def _run_single(sub_item: dict, sub_target: str, base_angle: dict, step_label: str = "") -> list[dict]:
        merged = {**base_angle, **(angle_overrides or {})}
        clamped = _clamp_angle_to_scope(merged, active_policy, is_network=_is_network_target(target))
        angle_lbl = str(clamped.get("angle_name") or clamped.get("name") or "default")
        if on_step:
            on_step(item["id"], step_label or sub_item["id"])
        if on_telemetry:
            on_telemetry({
                "kind": "tool_start",
                "item_id": item["id"],
                "sub_item_id": sub_item["id"],
                "target": sub_target,
                "step": step_label or sub_item["kind"],
                "angle": angle_lbl,
            })
        if on_event:
            on_event(f"▶ Firing {sub_item['id']} -> {sub_target} (angle: {angle_lbl})")
        t0 = time.monotonic()
        fn = p_exec if sub_item["kind"] == "probe" else f_exec
        res = fn(sub_item, sub_target, clamped, scope_policy=active_policy, scope_path=scope_path, on_line=on_line)
        elapsed_s = time.monotonic() - t0
        elapsed_ms = int(elapsed_s * 1000)
        executed_tools.update(res.get("tool_ids") or [sub_item["id"]])
        evs = list(res.get("events") or [])
        n_find = sum(1 for e in evs if e.get("type") == "finding")
        if on_telemetry:
            for ev in evs:
                et = ev.get("type")
                if et == "finding":
                    summary = str(ev.get("title") or ev.get("vuln_class") or "finding")
                elif et == "friction":
                    summary = str(ev.get("evidence_summary") or ev.get("friction_type") or "friction")
                elif et == "surface":
                    summary = str(ev.get("url") or "surface")
                else:
                    continue
                raw_tool_id = str(ev.get("tool_id") or sub_item["id"])
                raw_line_no = ev.get("raw_line_no")
                on_telemetry({
                    "kind": "fact_discovered",
                    "fact_type": et,
                    "tool_id": sub_item["id"],
                    "parent_item_id": item["id"],
                    "target": sub_target,
                    "summary": summary[:200],
                    "raw_ref": (
                        f"tool_events.jsonl#run={run_id}&tool={raw_tool_id}&line={raw_line_no}"
                        if run_id and raw_line_no
                        else None
                    ),
                })
        is_timeout = bool(res.get("timed_out")) or any(e.get("type") == "timeout" for e in evs)
        is_missing_img = bool(res.get("missing_image")) or any(e.get("type") == "missing_image" for e in evs)
        fix_hint = res.get("fix_hint") or next((e.get("fix_hint") for e in evs if e.get("type") == "missing_image"), None)
        step_health = [e for e in evs if e.get("type") == "health"]
        if on_telemetry:
            if step_health:
                for hev in step_health:
                    on_telemetry({
                        "kind": "health",
                        "item_id": sub_item["id"],
                        "parent_item_id": item["id"],
                        "url": str(hev.get("url") or sub_target),
                        "status_code": int(hev.get("status_code", 0)),
                        "latency_ms": int(hev.get("latency_ms", 0)),
                    })
            elif not is_timeout and not is_missing_img and res.get("ok"):
                # Only record measured runtime latency for healthy non-timeout runs so timeouts never skew latency avg
                on_telemetry({
                    "kind": "health",
                    "item_id": sub_item["id"],
                    "parent_item_id": item["id"],
                    "url": sub_target,
                    "status_code": 200,
                    "latency_ms": elapsed_ms,
                })
            on_telemetry({
                "kind": "tool_done",
                "item_id": item["id"],
                "sub_item_id": sub_item["id"],
                "target": sub_target,
                "ok": bool(res.get("ok")),
                "timed_out": is_timeout,
                "missing_image": is_missing_img,
                "fix_hint": fix_hint,
                "elapsed_ms": elapsed_ms,
                "findings": n_find,
                "error": str(res["error"]) if (not res.get("ok") and res.get("error")) else None,
            })
        if is_missing_img:
            step_errors.append(str(res.get("error") or f"{sub_item['id']} MISSING_IMAGE"))
            if on_event:
                on_event(f"📦 {sub_item['id']} MISSING_IMAGE — run: {fix_hint or 'docker pull <image>'}")
        elif is_timeout:
            step_errors.append(str(res.get("error") or f"{sub_item['id']} timed out"))
            if on_event:
                on_event(f"⏱ {sub_item['id']} timeout ({elapsed_s:.1f}s) · {n_find} partial finding(s): {str(res.get('error') or '')[:120]}")
        elif not res.get("ok") and res.get("error"):
            step_errors.append(str(res["error"]))
            if on_event:
                on_event(f"✖ {sub_item['id']} error ({elapsed_s:.1f}s): {str(res['error'])[:120]}")
        elif on_event:
            on_event(f"✓ {sub_item['id']} done ({elapsed_s:.1f}s) · {n_find} finding(s)")
        return evs

    if item["kind"] == "chain":
        chain_data = item["data"]
        steps = chain_data.get("steps", [])
        max_urls = int((chain_data.get("angle") or {}).get("max_discovered_urls", 5))
        for s_idx, step in enumerate(steps, 1):
            step_item = arsenal_registry.get_arsenal_item(step["item_id"], default_dir=default_dir, live_dir=live_dir)
            if step_item is None:
                step_errors.append(f"Chain step '{step.get('step_id')}' references missing item '{step.get('item_id')}'")
                continue
            src_mode = step.get("input_source", "target")
            targets_for_step = discovered_surfaces[:max_urls] if (src_mode == "previous_surfaces_or_target" and discovered_surfaces) else [target]
            for st in targets_for_step:
                step_events = _run_single(step_item, st, (step_item.get("data") or {}).get("angle") or {}, step_label=f"step {s_idx}/{len(steps)}: {step_item['id']}")
                all_events.extend(step_events)
                for ev in step_events:
                    if ev.get("type") == "surface" and ev.get("url") and ev["url"] not in discovered_surfaces:
                        discovered_surfaces.append(ev["url"])
    else:
        all_events = _run_single(item, target, (item.get("data") or {}).get("angle") or {}, step_label=item["kind"])
        for ev in all_events:
            if ev.get("type") == "surface" and ev.get("url") and ev["url"] not in discovered_surfaces:
                discovered_surfaces.append(ev["url"])

    findings = [e for e in all_events if e.get("type") == "finding"]
    frictions = [e for e in all_events if e.get("type") == "friction"]
    health_events = [e for e in all_events if e.get("type") == "health"]

    if item["kind"] == "probe" and discovered_surfaces:
        non_root = [u for u in discovered_surfaces if not u.rstrip("/").endswith(target.rstrip("/"))]
        if non_root:
            frictions.append({
                "type": "friction", "friction_type": "unexplored_surface",
                "evidence_summary": f"Discovered {len(non_root)} surface(s) with no chained follow-up: {', '.join(non_root[:5])}",
                "suggested_upgrade_kind": "tool_chain",
            })

    ledger_summary = incident_ledger.record_incidents(target, findings, ledger_path=ledger_path)
    mitigated_ids: list[str] = []
    if reconcile and not step_errors:
        active_fps_by_tool: dict[str, set[str]] = {tid: set() for tid in executed_tools}
        for f in findings:
            tid = str(f.get("tool_id") or item_id)
            _inc_id, fp = incident_ledger.compute_fingerprint(
                target,
                str(f.get("vuln_class") or "unknown"),
                str(f.get("location") or target),
                tid,
                severity=str(f.get("severity") or "medium"),
            )
            active_fps_by_tool.setdefault(tid, set()).add(fp)
        for tid, fps in active_fps_by_tool.items():
            mitigated_ids.extend(incident_ledger.reconcile_mitigated(target, tid, fps, ledger_path=ledger_path))

    upgrade_requests = []
    for fr in frictions:
        rec, path, action = emit_upgrade_request(
            target=target, arsenal_item_id=item_id,
            friction_type=str(fr.get("friction_type") or "inconclusive_signal"),
            evidence_summary=str(fr.get("evidence_summary") or ""),
            suggested_upgrade_kind=str(fr.get("suggested_upgrade_kind") or "tool_profile"),
            candidates_dir=candidates_dir,
        )
        upgrade_requests.append({"request_id": rec["request_id"], "friction_type": rec["friction_type"], "action": action, "path": str(path)})

    # Auto-update continuous domain-scoped agent-ready Markdown security report
    auto_write = config.REPORT_AUTO_WRITE if report_auto_write is None else bool(report_auto_write)
    upd_mode = (report_update_mode or config.REPORT_UPDATE_MODE).strip().lower()
    had_finding_change = bool(
        (ledger_summary.get("created") or [])
        or (ledger_summary.get("updated") or [])
        or (ledger_summary.get("reopened") or [])
        or mitigated_ids
    )
    security_report_path: str | None = None
    if auto_write and (upd_mode == "on_pass" or had_finding_change):
        try:
            from reporter import security_report  # noqa: E402

            eff_report_dir = report_dir if report_dir is not None else (
                ledger_path.parent if ledger_path != config.INCIDENTS_LEDGER_FILE else config.REPORT_DIR
            )
            rep = security_report.generate_domain_security_report(
                target,
                ledger_path=ledger_path,
                scope_path=scope_path,
                report_dir=eff_report_dir,
            )
            security_report_path = str(rep["path"])
        except Exception:
            security_report_path = None

    return {
        "ok": not step_errors, "blocked": False, "error": "; ".join(step_errors) if step_errors else None,
        "item_id": item_id, "target": target, "incidents": ledger_summary,
        "mitigated": mitigated_ids, "upgrade_requests": upgrade_requests,
        "health_events": health_events, "surfaces": discovered_surfaces,
        "security_report_path": security_report_path,
    }
