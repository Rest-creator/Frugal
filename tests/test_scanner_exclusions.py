"""Code scanners must skip third-party packages whatever the virtualenv is called."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("tool", ["sast-rules", "secret-scanner"])
def test_native_scanners_skip_oddly_named_virtualenv(tmp_path: Path, tool: str) -> None:
    spec = importlib.util.spec_from_file_location(f"scan_{tool}", ROOT / "tools" / tool / "scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    bad = "eval(x)\nAPI_KEY = 'abcdefghij0123456789'\n"
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text(bad)
    env = tmp_path / "services" / "cleaning_venv"
    (env / "src").mkdir(parents=True)
    (env / "pyvenv.cfg").write_text("home = /usr/bin\n")
    (env / "src" / "pkg.py").write_text(bad)

    assert {f["file"] for f in mod.analyze(str(tmp_path))} == {str(tmp_path / "app" / "main.py")}


def test_build_docker_command_adds_only_requested_capabilities() -> None:
    from sandbox import runner

    base = runner.build_docker_command("img", ["x"])
    assert "--cap-drop=ALL" in base
    assert not any(a.startswith("--cap-add=") for a in base)

    withcap = runner.build_docker_command("img", ["x"], cap_add=("DAC_READ_SEARCH",))
    assert "--cap-drop=ALL" in withcap  # still dropped by default
    assert "--cap-add=DAC_READ_SEARCH" in withcap


def test_local_path_scan_keeps_profile_duration_network_scan_is_clamped() -> None:
    from prober import adversarial_runner as ar

    policy = {"max_rps": 5.0, "max_concurrency": 2, "max_duration_s": 60}
    angle = {"max_duration_s": 240}
    # A filesystem scan has no remote victim, so it keeps its own budget...
    assert ar._clamp_angle_to_scope(angle, policy, is_network=False)["max_duration_s"] == 240
    # ...a network scan is still held to the scope's low-and-slow cap.
    assert ar._clamp_angle_to_scope(angle, policy, is_network=True)["max_duration_s"] == 60


@pytest.mark.parametrize("tool", ["gitleaks", "trivy"])
def test_docker_code_scanners_add_read_capability(tool: str) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(f"{tool}_scan", ROOT / "tools" / tool / "scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "DAC_READ_SEARCH" in mod.CAP_ADD


@pytest.mark.docker
def test_trivy_and_gitleaks_read_owner_only_files_under_sandbox(tmp_path: Path) -> None:
    """Root in the sandbox drops all caps; without DAC_READ_SEARCH a 0600 file
    aborts trivy's walk and hides secrets from gitleaks."""
    import importlib.util
    import os

    (tmp_path / "app.py").write_text("x = 1\n")
    secret = tmp_path / "id_rsa"
    secret.write_text("AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLEBADKEY1234567890ab\n")
    os.chmod(secret, 0o600)

    for tool in ("trivy", "gitleaks"):
        spec = importlib.util.spec_from_file_location(f"{tool}_scan2", ROOT / "tools" / tool / "scan.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rc, _hits, err = mod.analyze(str(tmp_path))
        assert rc in (0, 3), f"{tool}: {err}"  # 3 == image not pulled (skip-ok on a bare host)
        if rc == 0:
            assert not err or "permission denied" not in err, f"{tool} still blocked: {err}"
