"""Unit tests for local codebase & GitHub repo authorization and Trivy offline fix."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import scope as scope_mod  # noqa: E402
from api import scout as api_scout  # noqa: E402


def test_scope_validate_path_and_policy_guards(tmp_path: Path) -> None:
    repo_dir = tmp_path / "my-app"
    repo_dir.mkdir()
    other_dir = tmp_path / "unlisted"
    other_dir.mkdir()
    scope_file = tmp_path / "scope.json"

    # Reject root / home directory
    bad_policy = scope_mod.default_policy()
    bad_policy["allowlisted_paths"] = ["/"]
    errs = scope_mod.validate_policy(bad_policy)
    assert errs and "root or entire home" in errs[0]

    # Save valid policy with only repo_dir
    good_policy = scope_mod.default_policy()
    good_policy["allowlisted_paths"] = [str(repo_dir)]
    good_policy["allowlisted_repos"] = ["owner/my-app"]
    scope_mod.save_scope(good_policy, scope_path=scope_file)

    ok_allowed, _ = scope_mod.validate_path(str(repo_dir), scope_path=scope_file)
    assert ok_allowed is True
    ok_other, reason = scope_mod.validate_path(str(other_dir), scope_path=scope_file)
    assert ok_other is False and "allowlisted_paths" in reason

    # Self-audit inside Frugal root always allowed
    ok_self, _ = scope_mod.validate_path(str(ROOT / "config.py"), scope_path=scope_file)
    assert ok_self is True


def test_cli_target_set_add_path_and_repo_json(tmp_path: Path) -> None:
    repo_dir = tmp_path / "sample-repo"
    repo_dir.mkdir()
    scope_file = tmp_path / "scope.json"
    cli_py = ROOT / "frugal_cli.py"

    proc = subprocess.run(
        [
            sys.executable,
            str(cli_py),
            "target",
            "set",
            "--add-path",
            str(repo_dir),
            "--add-repo",
            "tinomupezeni/sample-repo",
            "--scope-file",
            str(scope_file),
            "--json",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert str(repo_dir.resolve()) in data["allowlisted_paths"]
    assert "tinomupezeni/sample-repo" in data["allowlisted_repos"]


def test_trivy_runs_offline_with_network_none(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("frugal_trivy_scan", ROOT / "tools" / "trivy" / "scan.py")
    assert spec and spec.loader
    trivy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(trivy)

    fake_res = trivy.docker_runner.DockerRunResult(ok=True, returncode=0, stdout='{"Results": []}', stderr="")
    with (
        patch.object(trivy.docker_runner, "image_available", return_value=(True, trivy.IMAGE)),
        patch.object(trivy.docker_runner, "run_docker_tool", return_value=fake_res) as mock_run,
    ):
        rc, hits, err = trivy.analyze(str(tmp_path))

    assert rc == 0 and hits == [] and err is None
    _args, kwargs = mock_run.call_args
    assert kwargs["network_mode"] == "none"
    cmd_args = _args[1]
    assert "--skip-db-update" in cmd_args
    assert "--offline-scan" in cmd_args


def test_local_codebases_and_github_routes(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.json"
    scope_mod.save_scope(scope_mod.default_policy(), scope_path=scope_file)

    with patch.object(api_scout.config, "SCOPE_FILE", scope_file):
        local = api_scout.list_local_codebases()
        assert isinstance(local["codebases"], list)
        assert any(c["name"] == "Frugal" for c in local["codebases"])

        # Invalid repo rejected with 400
        with pytest.raises(HTTPException) as bad:
            api_scout.clone_github_repo(api_scout.GithubCloneRequest(repo="../../etc/passwd"))
        assert bad.value.status_code == 400

        # Mocked `gh repo list`
        fake_list = subprocess.CompletedProcess(
            args=["gh"],
            returncode=0,
            stdout=json.dumps([
                {
                    "nameWithOwner": "owner/demo",
                    "url": "https://github.com/owner/demo",
                    "isPrivate": True,
                    "updatedAt": "2026-12-25T00:00:00Z",
                    "defaultBranchRef": {"name": "main"},
                }
            ]),
            stderr="",
        )
        with (
            patch.object(api_scout.shutil, "which", return_value="/usr/bin/gh"),
            patch.object(api_scout.subprocess, "run", return_value=fake_list),
        ):
            gh = api_scout.list_github_repos()
        assert gh["available"] is True
        assert gh["repos"][0]["nameWithOwner"] == "owner/demo"

        # Mocked `gh repo clone` authorizes path + repo
        fake_clone = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout="", stderr="")
        with (
            patch.object(api_scout.config, "REPORTS_DIR", tmp_path / "reports"),
            patch.object(api_scout.shutil, "which", return_value="/usr/bin/gh"),
            patch.object(api_scout.subprocess, "run", return_value=fake_clone),
        ):
            res = api_scout.clone_github_repo(api_scout.GithubCloneRequest(repo="owner/demo"))
        assert res["ok"] is True
        assert res["repo"] == "owner/demo"
        assert "owner/demo" in res["scope"]["allowlisted_repos"]
        assert res["path"] in res["scope"]["allowlisted_paths"]
