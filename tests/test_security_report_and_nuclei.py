"""Tests for bounded Nuclei timeout handling & continuous agent-ready domain Markdown reports."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import scope
from prober import adversarial_runner
from reporter import incident_ledger, security_report
from sandbox.runner import DockerRunResult


def _load_nuclei_scan():
    spec = importlib.util.spec_from_file_location("frugal_nuclei_scan", ROOT / "tools" / "nuclei" / "scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_nuclei_build_args_bounds_baseline_fast_and_strips_exposure() -> None:
    nc = _load_nuclei_scan()
    args = nc.build_nuclei_args(
        "https://example.internal",
        angle_name="baseline-fast",
        tags=["headers", "exposure", "cors", "ssl"],
        rate_limit=2,
        concurrency=1,
        req_timeout_s=15,
        retries=3,
    )
    assert "-duc" in args
    assert "-no-interactsh" in args
    assert "-timeout" in args and args[args.index("-timeout") + 1] == "5"
    assert "-retries" in args and args[args.index("-retries") + 1] == "1"
    assert "-rate-limit" in args and args[args.index("-rate-limit") + 1] == "2"
    assert "-mhe" in args and args[args.index("-mhe") + 1] == "5"
    tags_val = args[args.index("-tags") + 1]
    assert "exposure" not in tags_val
    assert "headers" in tags_val


def test_nuclei_timeout_preserves_partial_findings_and_returns_124() -> None:
    nc = _load_nuclei_scan()
    pol = scope.default_policy()
    pol["allowlisted_urls"] = ["https://staging.example.test"]

    partial_jsonl = json.dumps({
        "template-id": "http-missing-security-headers",
        "info": {"severity": "medium", "name": "Missing HSTS"},
        "matched-at": "https://staging.example.test/",
    }) + "\n"

    fake_res = DockerRunResult(
        ok=False,
        returncode=124,
        stdout=partial_jsonl,
        stderr="context deadline exceeded",
        error="docker container timed out after 25s (projectdiscovery/nuclei:latest)",
        timed_out=True,
    )

    with (
        patch.object(nc.docker_runner, "image_available", return_value=(True, nc.IMAGE)),
        patch.object(nc.docker_runner, "run_docker_tool", return_value=fake_res),
    ):
        rc, hits, err = nc.analyze("https://staging.example.test", scope_policy=pol, max_duration_s=25)

    assert rc == 124
    assert len(hits) == 1
    assert hits[0]["template_id"] == "http-missing-security-headers"
    assert err is not None and "TIMEOUT" in err


def test_adversarial_runner_timeout_preserves_partial_findings_and_skips_latency_skew(tmp_path: Path) -> None:
    pol = scope.default_policy()
    pol["allowlisted_urls"] = ["https://staging.example.test"]
    scope_path = tmp_path / "scope.json"
    scope.save_scope(pol, scope_path=scope_path)
    ledger_path = tmp_path / "incidents.jsonl"
    candidates_dir = tmp_path / "candidates"
    telemetry: list[dict] = []

    def fake_timeout_profile(item, target, angle, **kwargs):
        return {
            "ok": False,
            "timed_out": True,
            "error": "nuclei TIMEOUT after 25s (1 partial finding(s))",
            "events": [
                {
                    "type": "finding",
                    "vuln_class": "missing_hsts",
                    "title": "Missing HSTS",
                    "severity": "medium",
                    "location": target,
                    "tool_id": "nuclei",
                    "evidence": {"snippet": "HSTS absent", "artifact": None},
                },
                {"type": "timeout", "tool_id": "nuclei", "detail": "TIMEOUT after 25s", "partial_findings": 1},
            ],
            "tool_ids": ["nuclei"],
        }

    res = adversarial_runner.execute_arsenal_item(
        "web-auth-surface-low-and-slow",
        "https://staging.example.test",
        scope_policy=pol,
        scope_path=scope_path,
        live_dir=tmp_path / "arsenal_live",
        ledger_path=ledger_path,
        candidates_dir=candidates_dir,
        profile_executor=fake_timeout_profile,
        on_telemetry=telemetry.append,
        report_dir=tmp_path / "reports",
        report_auto_write=True,
        report_update_mode="on_finding",
    )

    assert len(res["incidents"]["created"]) == 1
    assert not any(ev["kind"] == "health" for ev in telemetry), "Timeout must not skew latency oscilloscope"
    done_ev = next(ev for ev in telemetry if ev["kind"] == "tool_done")
    assert done_ev["timed_out"] is True
    # Auto-written domain security report exists
    expected_rep = tmp_path / "reports" / "staging.example.test" / "security_report.md"
    assert expected_rep.exists()
    assert res["security_report_path"] == str(expected_rep)


def test_domain_security_report_agent_ready_structure_and_deduplication(tmp_path: Path) -> None:
    scope_path = tmp_path / "scope.json"
    pol = scope.default_policy()
    pol["allowlisted_hosts"] = ["app.example.test"]
    scope.save_scope(pol, scope_path=scope_path)

    ledger_path = tmp_path / "incidents.jsonl"
    incident_ledger.record_incidents(
        "https://app.example.test",
        [
            {
                "tool_id": "http_endpoint_enum",
                "vuln_class": "sensitive_endpoint_exposure",
                "title": "Sensitive endpoint accessible (/.env)",
                "severity": "critical",
                "location": "https://app.example.test/.env",
                "evidence": "HTTP 200 on GET https://app.example.test/.env",
            },
            {
                "tool_id": "web-headers-tls",
                "vuln_class": "missing_hsts",
                "title": "Missing HSTS on /",
                "severity": "medium",
                "location": "https://app.example.test/",
                "evidence": "HSTS absent on /",
            },
            {
                "tool_id": "web-headers-tls",
                "vuln_class": "missing_hsts",
                "title": "Missing HSTS on /api",
                "severity": "medium",
                "location": "https://app.example.test/api",
                "evidence": "HSTS absent on /api",
            },
        ],
        ledger_path=ledger_path,
    )

    rep = security_report.generate_domain_security_report(
        "https://app.example.test",
        ledger_path=ledger_path,
        scope_path=scope_path,
        probe_state_path=tmp_path / "probe_state.json",
        report_dir=tmp_path / "reports",
        snapshot=True,
    )

    md = rep["path"].read_text(encoding="utf-8")
    assert rep["domain"] == "app.example.test"
    # Repeated missing_hsts across 2 routes collapses into 1 deduplicated incident (total: 2)
    assert rep["incident_count"] == 2
    assert rep["open_count"] == 2
    assert rep["snapshot_path"] is not None and rep["snapshot_path"].exists()
    assert "## 1. Executive Summary & Metadata" in md
    assert "## 2. Prioritized Patch Queue" in md
    assert "## 3. Detailed Findings (Agent-Ready Patch Specs)" in md
    assert "#### Evidence & Reproduction" in md
    assert "#### Root Cause & Impact" in md
    assert "#### Agent Remediation Spec" in md
    assert "#### Verification Command" in md
    assert "**Do NOT break:**" in md
    assert "`missing_hsts`" in md
    assert "`/`, `/api`" in md


def test_nuclei_maps_directory_names_to_real_tags_and_excludes_destructive() -> None:
    nc = _load_nuclei_scan()
    args = nc.build_nuclei_args("https://hbca.tech", angle_name="exposures-and-cves", tags=["exposures", "cves", "misconfig"])
    assert args[args.index("-tags") + 1] == "exposure,cve,misconfig"
    assert "dos" in args[args.index("-etags") + 1].split(",")
    assert args[args.index("-t") + 1] == nc.TEMPLATES_DIR


def test_nuclei_shard_path_selects_one_shard_file_and_wraps() -> None:
    nc = _load_nuclei_scan()
    assert nc.shard_templates_path(None) == nc.TEMPLATES_DIR
    assert nc.shard_templates_path(0) == f"{nc.SHARDS_DIR}/00.txt"
    # A shard index past the count wraps, so the probe cursor can grow without bound.
    assert nc.shard_templates_path(nc.SHARD_COUNT + 3) == f"{nc.SHARDS_DIR}/03.txt"
    args = nc.build_nuclei_args("https://hbca.tech", shard_index=5)
    assert args[args.index("-t") + 1] == f"{nc.SHARDS_DIR}/05.txt"


@pytest.mark.docker
def test_nuclei_shard_completes_within_pass_budget_under_sandbox() -> None:
    """Image presence does not prove a tool runs in the read-only sandbox, and an
    oversized shard that never finishes would re-cover the same templates forever."""
    nc = _load_nuclei_scan()
    res = nc.docker_runner.run_docker_tool(
        nc.IMAGE,
        ["-tl", "-duc", "-silent", "-t", nc.shard_templates_path(0)],
        cache_volume=nc.CACHE_VOLUME,
        env=nc.NUCLEI_ENV,
        timeout=60,
    )
    assert res.returncode == 0, (res.stderr[-500:] or res.error or f"shards missing — {nc.UPDATE_HINT}")
    listed = res.stdout.count(".yaml")
    assert listed > 0, nc.UPDATE_HINT
    # One shard must be small enough that a low-and-slow pass can finish it.
    assert listed < 150, f"shard 0 has {listed} templates; too big to complete in a pass"
