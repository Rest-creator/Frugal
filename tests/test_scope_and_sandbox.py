"""Unit tests for Phase 1: Fail-Closed Target Scope & Hardened Docker Sandbox."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import scope  # noqa: E402
from sandbox.runner import build_docker_command, run_docker_tool  # noqa: E402


def _load_module(rel_path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestTargetScope(unittest.TestCase):
    def test_fails_closed_when_scope_file_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "scope.json"
            ok, reason = scope.validate_target("10.211.55.10", scope_path=missing)
            self.assertFalse(ok)
            self.assertIn("No authorized target scope", reason)

    def test_fails_closed_when_allowlists_empty(self):
        policy = scope.default_policy()
        ok, reason = scope.validate_target("victim", policy=policy, resolve_dns=False)
        self.assertFalse(ok)
        self.assertIn("empty allowlists", reason)

    def test_allowlist_hosts_cidrs_and_urls(self):
        policy = {
            "allowlisted_hosts": ["victim", "app.internal"],
            "allowlisted_cidrs": ["10.211.55.0/24"],
            "allowlisted_urls": ["https://staging.example.com/api"],
            "blocked_cidrs": list(scope.DEFAULT_BLOCKED_CIDRS),
            "max_rps": 5.0,
            "max_concurrency": 2,
            "max_duration_s": 60,
        }
        self.assertTrue(scope.validate_target("victim", policy=policy, resolve_dns=False)[0])
        self.assertTrue(scope.validate_target("10.211.55.10", policy=policy, resolve_dns=False)[0])
        self.assertTrue(scope.validate_target("http://10.211.55.20:8080/login", policy=policy, resolve_dns=False)[0])
        self.assertTrue(scope.validate_target("https://staging.example.com/api/v1", policy=policy, resolve_dns=False)[0])

        # Out-of-scope and lookalike URLs must be rejected
        self.assertFalse(scope.validate_target("https://staging.example.com.evil.com/api", policy=policy, resolve_dns=False)[0])
        self.assertFalse(scope.validate_target("https://staging.example.com/admin", policy=policy, resolve_dns=False)[0])
        self.assertFalse(scope.validate_target("8.8.8.8", policy=policy, resolve_dns=False)[0])

    def test_blocked_cidrs_override_broad_allowlist(self):
        broad_policy = {
            "allowlisted_hosts": ["169.254.169.254"],
            "allowlisted_cidrs": ["0.0.0.0/0", "::/0"],
            "allowlisted_urls": ["http://169.254.169.254/latest/meta-data/"],
            "blocked_cidrs": [],  # mandatory defaults must still apply!
            "max_rps": 5.0,
            "max_concurrency": 2,
            "max_duration_s": 60,
        }
        for blocked_target in (
            "169.254.169.254",
            "http://169.254.169.254/latest/meta-data/",
            "fe80::1",
            "0.0.0.0",
        ):
            ok, reason = scope.validate_target(blocked_target, policy=broad_policy, resolve_dns=False)
            self.assertFalse(ok, f"Expected {blocked_target} to be blocked")
            self.assertIn("blocked", reason.lower())

    def test_tool_wrappers_enforce_scope_before_network_calls(self):
        nuclei_mod = _load_module("tools/nuclei/scan.py", "nuclei_scope_test")
        rc, hits, err = nuclei_mod.analyze("https://example.com", scope_policy=scope.default_policy())
        self.assertEqual(rc, 2)
        self.assertEqual(hits, [])
        self.assertIn("SCOPE BLOCKED", err or "")

        web_mod = _load_module("tools/web-headers-tls/scan.py", "web_scope_test")
        with self.assertRaises(web_mod.ScopeBlockedError):
            web_mod.analyze("http://169.254.169.254/latest/meta-data/", scope_policy=scope.default_policy())

    def test_bare_domain_auto_normalizes_to_https_and_blocks_plain_http(self):
        from orchestrator import probe_loop

        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "scope.json"
            pol = scope.default_policy()
            pol["allowlisted_hosts"] = ["hbca.tech"]
            scope.save_scope(pol, scope_path=scope_path)

            saved = scope.load_scope(scope_path)
            self.assertIn("hbca.tech", saved["allowlisted_hosts"])
            self.assertIn("https://hbca.tech", saved["allowlisted_urls"])
            self.assertNotIn("http://hbca.tech", saved["allowlisted_urls"])

            # Bare host & HTTPS allowed; plain HTTP blocked unless explicitly allowlisted
            self.assertTrue(scope.validate_target("hbca.tech", policy=saved, resolve_dns=False)[0])
            self.assertTrue(scope.validate_target("https://hbca.tech/api", policy=saved, resolve_dns=False)[0])
            self.assertFalse(scope.validate_target("http://hbca.tech", policy=saved, resolve_dns=False)[0])

            # probe_loop normalizes bare domain to https://hbca.tech
            self.assertEqual(probe_loop.resolve_default_target(saved), "https://hbca.tech")
            self.assertEqual(probe_loop.normalize_probe_target("hbca.tech"), "https://hbca.tech")


class TestHardenedSandbox(unittest.TestCase):
    def test_build_docker_command_enforces_hardening_flags(self):
        cmd = build_docker_command(
            "python:3.12-slim",
            ["python3", "-B", "/sandbox/script.py"],
            mounts=[(ROOT / "config.py", "/sandbox/config.py", True)],
        )
        self.assertIn("--rm", cmd)
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--security-opt=no-new-privileges:true", cmd)
        self.assertIn("--pids-limit=256", cmd)
        self.assertIn("--cpus=1.0", cmd)
        self.assertIn("--memory=512m", cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn("--network=none", cmd)
        self.assertIn("--tmpfs", cmd)
        self.assertIn("/tmp:rw,noexec,nosuid,size=64m", cmd)

    def test_build_docker_command_supports_non_root_user_mapping(self):
        cmd = build_docker_command(
            "python:3.12-slim",
            ["python3", "-B", "/sandbox/script.py"],
            mounts=[(ROOT / "config.py", "/sandbox/config.py", True)],
            user="1000:1000",
        )
        self.assertIn("--user", cmd)
        idx = cmd.index("--user")
        self.assertEqual(cmd[idx + 1], "1000:1000")
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--read-only", cmd)

    def test_run_docker_tool_blocks_network_without_authorized_target(self):
        res_missing = run_docker_tool("python:3.12-slim", ["python3", "--version"], network_mode="bridge")
        self.assertFalse(res_missing.ok)
        self.assertIn("SCOPE BLOCKED", res_missing.error or "")

        res_blocked = run_docker_tool(
            "python:3.12-slim",
            ["python3", "--version"],
            network_mode="bridge",
            target="http://169.254.169.254/",
            scope_policy=scope.default_policy(),
        )
        self.assertFalse(res_blocked.ok)
        self.assertIn("SCOPE BLOCKED", res_blocked.error or "")


if __name__ == "__main__":
    unittest.main()
