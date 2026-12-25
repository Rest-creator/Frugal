"""Unit tests for the 5 new Docker-backed offensive web tool wrappers & surface chaining."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from orchestrator import probe_loop  # noqa: E402
from prober import adversarial_runner  # noqa: E402
from sandbox import runner as sandbox_runner  # noqa: E402


def _load_tool_module(name: str):
    path = ROOT / "tools" / name / "scan.py"
    spec = importlib.util.spec_from_file_location(f"frugal_tool_{name}", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_katana_parser_and_scope_block() -> None:
    mod = _load_tool_module("katana")
    raw = "\n".join([
        json.dumps({"request": {"endpoint": "https://app.test/api/v1/users"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"endpoint": "https://app.test/swagger.json"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"endpoint": "https://app.test/api/v1/users"}}),  # duplicate
        "https://app.test/health",
    ])
    hits = mod.parse_katana_jsonl(raw)
    assert [h["url"] for h in hits] == [
        "https://app.test/api/v1/users",
        "https://app.test/swagger.json",
        "https://app.test/health",
    ]
    assert hits[1]["sensitive"] is True
    assert hits[0]["sensitive"] is False

    rc, _h, err = mod.analyze("https://evil.example.org", scope_policy={"allowlisted_hosts": ["app.test"]})
    assert rc == 2 and "SCOPE BLOCKED" in (err or "")


def test_ffuf_parser_and_scope_block() -> None:
    mod = _load_tool_module("ffuf")
    raw = json.dumps({
        "results": [
            {"url": "https://app.test/api/v1", "status": 200, "length": 512, "input": {"FUZZ": "api/v1"}},
            {"url": "https://app.test/.env", "status": 200, "length": 120, "input": {"FUZZ": ".env"}},
        ]
    })
    hits = mod.parse_ffuf_jsonl(raw)
    assert len(hits) == 2
    assert hits[0]["severity"] == "medium"
    assert hits[1]["severity"] == "high"

    rc, _h, err = mod.analyze("https://evil.example.org", scope_policy={"allowlisted_hosts": ["app.test"]})
    assert rc == 2 and "SCOPE BLOCKED" in (err or "")


def test_naabu_parser_and_scope_block() -> None:
    mod = _load_tool_module("naabu")
    raw = "\n".join([
        json.dumps({"host": "app.test", "ip": "1.2.3.4", "port": 443}),
        json.dumps({"host": "app.test", "ip": "1.2.3.4", "port": 5432}),
        json.dumps({"host": "app.test", "ip": "1.2.3.4", "port": 5432}),  # duplicate
        json.dumps({"host": "app.test", "ip": "1.2.3.4", "port": 8081}),
    ])
    hits = mod.parse_naabu_jsonl(raw)
    assert [h["port"] for h in hits] == [443, 5432, 8081]
    assert hits[1]["sensitive"] is True
    assert hits[2]["sensitive"] is False

    rc, _h, err = mod.analyze("https://evil.example.org", scope_policy={"allowlisted_hosts": ["app.test"]})
    assert rc == 2 and "SCOPE BLOCKED" in (err or "")


def test_testssl_parser_and_scope_block() -> None:
    mod = _load_tool_module("testssl")
    raw = json.dumps([
        {"id": "TLS1", "severity": "MEDIUM", "finding": "TLS 1.0 offered"},
        {"id": "TLS1_3", "severity": "OK", "finding": "offered"},
        {"id": "BREACH", "severity": "LOW", "finding": "potentially vulnerable"},
    ])
    hits = mod.parse_testssl_json(raw)
    assert [(h["id"], h["severity"]) for h in hits] == [("TLS1", "medium"), ("BREACH", "low")]

    rc, _h, err = mod.analyze("https://evil.example.org", scope_policy={"allowlisted_hosts": ["app.test"]})
    assert rc == 2 and "SCOPE BLOCKED" in (err or "")


def test_zap_parser_and_scope_block() -> None:
    mod = _load_tool_module("zap")
    raw = json.dumps({
        "site": [{
            "alerts": [
                {"pluginid": "10038", "name": "CSP Header Not Set", "riskcode": "2", "count": "3"},
                {"pluginid": "10021", "name": "Info Disclosure", "riskcode": "0", "count": "1"},
                {"pluginid": "40012", "name": "XSS", "riskcode": "3", "count": "1"},
            ]
        }]
    })
    hits = mod.parse_zap_json(raw)
    assert [(h["plugin_id"], h["severity"], h["count"]) for h in hits] == [
        ("10038", "medium", 3),
        ("40012", "high", 1),
    ]

    rc, _h, err = mod.analyze("https://evil.example.org", scope_policy={"allowlisted_hosts": ["app.test"]})
    assert rc == 2 and "SCOPE BLOCKED" in (err or "")


def test_parse_surface_lines_and_chain_missing_image_skip(tmp_path: Path) -> None:
    stdout = "\n".join([
        "Frugal Katana",
        "  SURFACE: https://app.test/api/users",
        "  SURFACE: https://app.test/api/users",  # duplicate
        "  SURFACE: https://app.test/graphql",
        "  SURFACE: not-a-url",
    ])
    surfaces = adversarial_runner._parse_surface_lines(stdout, "katana")
    assert surfaces == [
        {"type": "surface", "url": "https://app.test/api/users", "tool_id": "katana"},
        {"type": "surface", "url": "https://app.test/graphql", "tool_id": "katana"},
    ]

    # Chain referencing an unpulled Docker tool (katana) must be skipped cleanly in live auto-rotate
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(
        json.dumps(
            {
                "allowlisted_hosts": ["app.test"],
                "allowlisted_urls": ["https://app.test"],
                "allowlisted_cidrs": [],
                "blocked_cidrs": ["169.254.0.0/16", "fe80::/10", "0.0.0.0/8"],
                "max_rps": 3.0,
                "max_concurrency": 2,
                "max_duration_s": 30,
            }
        )
    )
    fake_arsenal = [
        {
            "id": "web-katana-to-nuclei",
            "kind": "chain",
            "target_types": ["url"],
            "data": {"steps": [{"item_id": "web-katana-crawl"}, {"item_id": "web-nuclei-exposures-and-cves"}]},
        },
        {"id": "web-katana-crawl", "kind": "profile", "target_types": ["url"], "data": {"tool_id": "katana"}},
        {"id": "web-baseline-headers", "kind": "profile", "target_types": ["url"], "data": {"tool_id": "web-headers-tls"}},
    ]
    fired: list[str] = []

    def fake_exec(item_id: str, target: str, **_kw):
        fired.append(item_id)
        return {"ok": True, "item_id": item_id, "target": target, "health_events": []}

    with (
        patch.object(probe_loop.arsenal_registry, "list_arsenal", return_value=fake_arsenal),
        patch.object(
            sandbox_runner,
            "image_available",
            side_effect=lambda img: (False, "missing") if "katana" in img else (True, img),
        ),
        patch.object(probe_loop.adversarial_runner, "execute_arsenal_item", side_effect=fake_exec),
    ):
        probe_loop.run_probe_pass(
            target="https://app.test",
            state_path=tmp_path / "probe_state.json",
            scope_path=scope_path,
            ledger_path=tmp_path / "incidents.jsonl",
        )

    assert fired == ["web-baseline-headers"]
