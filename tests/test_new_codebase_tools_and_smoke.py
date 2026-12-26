"""New codebase-vuln tools (grype, checkov, hadolint, trufflehog) + the sandbox
readiness smoke test. The docker-marked tests actually run the images; the rest
are pure unit tests that run on a bare host."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

NEW_TOOLS = ("grype", "checkov", "hadolint", "trufflehog")


def _load(tool: str):
    spec = importlib.util.spec_from_file_location(f"{tool}_scan_t", ROOT / "tools" / tool / "scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- registry wiring -------------------------------------------------------

@pytest.mark.parametrize("tool_id", NEW_TOOLS)
def test_new_tool_registered_as_codebase_docker_tool(tool_id: str) -> None:
    from tools import registry

    tool = registry.get_tool(tool_id)
    assert tool is not None, f"{tool_id} missing from registry"
    assert tool.runtime == "docker"
    assert "codebase" in tool.target_types
    assert tool_id in registry.DOCKER_TOOL_IMAGES
    assert registry.smoke_command(tool_id), f"{tool_id} has no smoke command"


def test_hadolint_smoke_and_scan_name_the_binary() -> None:
    """The hadolint image has no ENTRYPOINT, so every argv must lead with the
    binary or docker exits 127."""
    from tools import registry

    assert registry.smoke_command("hadolint")[0] == "hadolint"


@pytest.mark.parametrize("tool_id", NEW_TOOLS)
def test_new_wrapper_image_matches_registry_and_adds_read_cap(tool_id: str) -> None:
    from tools import registry

    mod = _load(tool_id)
    assert mod.IMAGE == registry.DOCKER_TOOL_IMAGES[tool_id]
    assert "DAC_READ_SEARCH" in mod.CAP_ADD


def test_semgrep_runs_offline_not_bridge() -> None:
    """Regression: semgrep used network_mode='bridge' to fetch rules, which the
    scope gate blocks for a codebase target, so it ran on zero repos. It must now
    scan network=none against a pre-seeded offline ruleset."""
    src = (ROOT / "tools" / "semgrep" / "scan.py").read_text()
    assert 'network_mode="bridge"' not in src
    assert 'network_mode="none"' in src
    assert "/rules/security-audit.yaml" in src
    assert (ROOT / "tools" / "semgrep" / "update_rules.py").exists()


def test_trufflehog_has_exclude_paths() -> None:
    """Regression: trufflehog crawled .git/node_modules and timed out on big
    repos; it must pass --exclude-paths from a shipped regex file."""
    src = (ROOT / "tools" / "trufflehog" / "scan.py").read_text()
    assert "--exclude-paths" in src
    excl = (ROOT / "tools" / "trufflehog" / "exclude-paths.txt").read_text()
    assert "node_modules" in excl and ".git" in excl


def test_new_tools_route_to_long_timeout_branch() -> None:
    """Codebase scans have no remote victim; they keep the generous budget, not
    the 60s low-and-slow network clamp."""
    src = (ROOT / "prober" / "adversarial_runner.py").read_text()
    for tool_id in NEW_TOOLS:
        assert f'"{tool_id}"' in src


def test_new_profiles_exist_and_reference_their_tool() -> None:
    import json

    pairs = {
        "repo-grype-deps": "grype",
        "repo-checkov-iac": "checkov",
        "repo-hadolint-dockerfile": "hadolint",
        "repo-trufflehog-secrets": "trufflehog",
    }
    for profile_id, tool_id in pairs.items():
        data = json.loads((ROOT / "arsenal" / "default" / "profiles" / f"{profile_id}.json").read_text())
        assert data["tool_id"] == tool_id
        assert data["kind"] == "profile"
        assert "path" in data["target_types"]


# --- parsers ---------------------------------------------------------------

def test_grype_parser_extracts_cve() -> None:
    mod = _load("grype")
    raw = (
        '{"matches":[{"vulnerability":{"id":"CVE-2019-1","severity":"HIGH",'
        '"fix":{"versions":["2.2.1"]}},"artifact":{"name":"Django","version":"2.2.0",'
        '"locations":[{"path":"requirements.txt"}]}}]}'
    )
    hits = mod.parse_grype_json(raw)
    assert len(hits) == 1
    assert hits[0]["id"] == "CVE-2019-1" and hits[0]["severity"] == "HIGH"
    assert "Django@2.2.0" in hits[0]["detail"]


def test_grype_parser_filters_below_medium() -> None:
    mod = _load("grype")
    raw = '{"matches":[{"vulnerability":{"id":"CVE-x","severity":"LOW"},"artifact":{"name":"p","version":"1"}}]}'
    assert mod.parse_grype_json(raw) == []


def test_checkov_parser_handles_single_and_list() -> None:
    mod = _load("checkov")
    block = (
        '{"check_type":"terraform","results":{"failed_checks":['
        '{"check_id":"CKV_AWS_24","check_name":"SG open to world",'
        '"file_path":"/main.tf","file_line_range":[1,5],"severity":"HIGH"}]}}'
    )
    one = mod.parse_checkov_json(block)
    many = mod.parse_checkov_json(f"[{block}]")
    assert len(one) == len(many) == 1
    assert one[0]["id"] == "CKV_AWS_24"
    assert one[0]["target"] == "/main.tf:1"


def test_hadolint_parser_maps_levels_to_severity() -> None:
    mod = _load("hadolint")
    raw = (
        '[{"file":"Dockerfile","line":1,"column":1,"level":"error","code":"DL3007","message":"latest"},'
        '{"file":"Dockerfile","line":2,"column":1,"level":"info","code":"DL3059","message":"consolidate"}]'
    )
    hits = mod.parse_hadolint_json(raw)
    sev = {h["id"]: h["severity"] for h in hits}
    assert sev["DL3007"] == "HIGH"
    assert sev["DL3059"] == "LOW"


def test_hadolint_finds_dockerfiles_and_skips_vendored(tmp_path: Path) -> None:
    mod = _load("hadolint")
    (tmp_path / "Dockerfile").write_text("FROM x\n")
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "prod.Dockerfile").write_text("FROM y\n")
    (tmp_path / "Containerfile").write_text("FROM z\n")
    vendored = tmp_path / "node_modules" / "pkg"
    vendored.mkdir(parents=True)
    (vendored / "Dockerfile").write_text("FROM bad\n")
    names = {p.name for p in mod.find_dockerfiles(tmp_path)}
    assert names == {"Dockerfile", "prod.Dockerfile", "Containerfile"}


def test_trufflehog_parser_extracts_and_dedups() -> None:
    mod = _load("trufflehog")
    line = (
        '{"DetectorName":"AWS","Verified":false,"SourceMetadata":'
        '{"Data":{"Filesystem":{"file":"/target/a.env","line":3}}}}'
    )
    log = '{"level":"info","msg":"scanning"}'  # no DetectorName -> ignored
    hits = mod.parse_trufflehog_jsonl("\n".join([log, line, line]), Path("/repo"))
    assert len(hits) == 1  # deduped
    assert hits[0]["id"] == "AWS" and hits[0]["severity"] == "HIGH"


def test_trufflehog_verified_secret_is_critical() -> None:
    mod = _load("trufflehog")
    line = (
        '{"DetectorName":"Slack","Verified":true,"SourceMetadata":'
        '{"Data":{"Filesystem":{"file":"/target/x","line":1}}}}'
    )
    hits = mod.parse_trufflehog_jsonl(line, Path("/repo"))
    assert hits[0]["severity"] == "CRITICAL" and hits[0]["kind"] == "verified-secret"


# --- smoke test primitive --------------------------------------------------

def test_smoke_test_reports_missing_image_without_launching() -> None:
    from sandbox import runner

    res = runner.smoke_test("frugal/definitely-not-a-real-image:0", ["--version"])
    assert res.ok is False
    assert res.duration_ms == 0  # bailed before any container launch


def test_smoke_test_empty_command_is_a_clean_failure() -> None:
    from sandbox import runner

    # Even with a plausibly-present image name, no args == nothing to prove.
    res = runner.smoke_test("busybox:latest", [])
    assert res.ok is False


@pytest.mark.docker
@pytest.mark.parametrize("tool_id", NEW_TOOLS)
def test_new_tool_executes_under_hardened_sandbox(tool_id: str) -> None:
    from sandbox import runner
    from tools import registry

    image = registry.DOCKER_TOOL_IMAGES[tool_id]
    img_ok, _ = runner.image_available(image)
    if not img_ok:
        pytest.skip(f"{image} not pulled")
    res = runner.smoke_test(image, registry.smoke_command(tool_id))
    assert res.ok, f"{tool_id} failed sandbox smoke: {res.detail}"
    assert res.duration_ms > 0
