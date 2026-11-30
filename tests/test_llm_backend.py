"""Unit tests for Phase 4: Multi-CLI IGM Backend & Isolation."""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "igm"))

import llm_backend  # noqa: E402
import generate_candidate_llm  # noqa: E402


class TestLLMBackendIsolation(unittest.TestCase):
    def test_isolated_env_strips_enclosing_session_vars(self):
        base = {
            "PATH": "/usr/bin",
            "HOME": "/home/tester",
            "CLAUDECODE": "1",
            "CLAUDE_PROJECT_DIR": "/some/repo",
            "CLAUDE_CODE_ENTRYPOINT": "cli",
            "CLAUDE_CODE_SIMPLE": "1",
            "OLDPWD": "/old",
        }
        isolated = llm_backend.build_isolated_env("/tmp/empty-sandbox", base=base)
        self.assertEqual(isolated["PWD"], "/tmp/empty-sandbox")
        self.assertEqual(isolated["HOME"], "/home/tester")
        for forbidden in llm_backend.STRIPPED_ENV_VARS:
            self.assertNotIn(forbidden, isolated)

    def test_command_builders_include_required_isolation_flags(self):
        claude_cmd = llm_backend._build_claude_cmd("/usr/bin/claude", system="sys", model="sonnet")
        for flag in ("--safe-mode", "--setting-sources", "--no-session-persistence",
                     "--disable-slash-commands", "--strict-mcp-config", "--tools", "--system-prompt"):
            self.assertIn(flag, claude_cmd)
        self.assertIn("--model", claude_cmd)

        codex_cmd = llm_backend._build_codex_cmd("/usr/bin/codex", Path("/tmp/out.txt"), model="gpt-5")
        for flag in ("--sandbox", "read-only", "--ephemeral", "--skip-git-repo-check",
                     "--ignore-user-config", "--output-last-message"):
            self.assertIn(flag, codex_cmd)
        self.assertEqual(codex_cmd[-1], "-")

        agy_cmd = llm_backend._build_agy_cmd("/usr/bin/agy", model="gemini")
        for flag in ("--print", "--sandbox", "--disable-slash-commands", "--output-format"):
            self.assertIn(flag, agy_cmd)

    def test_installed_cli_preflights_verify_real_flags(self):
        # Runs --help only (zero inference, zero quota) against any installed CLIs.
        for cli in ("claude", "codex", "agy"):
            if shutil.which(cli):
                ok, detail = llm_backend.check_provider_ready(cli)
                self.assertTrue(ok, f"Expected installed {cli} CLI to pass preflight, got: {detail}")

    def test_named_provider_fails_closed_without_fallback(self):
        with mock.patch("llm_backend.shutil.which", return_value=None):
            with self.assertRaises(llm_backend.LLMBackendError):
                llm_backend.call_llm("sys", "user", provider="codex")

        with mock.patch("llm_backend.shutil.which", return_value="/fake/claude"):
            fake_help = mock.Mock(stdout="Usage: claude [no isolation flags]", stderr="", returncode=0)
            with mock.patch("llm_backend.subprocess.run", return_value=fake_help):
                with self.assertRaises(llm_backend.LLMBackendError) as ctx:
                    llm_backend.call_llm("sys", "user", provider="claude")
                self.assertIn("missing required isolation flags", str(ctx.exception))

    def test_json_extraction_and_adaptive_proposal_parsing(self):
        fenced = '```json\n{"detector_source": "print(1)", "rationale": "ok"}\n```'
        parsed = generate_candidate_llm.extract_json_object(fenced)
        self.assertEqual(parsed["detector_source"], "print(1)")

        raw_newlines = '{\n  "detector_source": "import sys\nprint(1)",\n  "rationale": "ok"\n}'
        parsed_nl = generate_candidate_llm.extract_json_object(raw_newlines)
        self.assertIn("print(1)", parsed_nl["detector_source"])

        finding_md = (
            "# Finding (PROBE-003-password-spray): Spray\n"
            "**Type:** false_negative\n"
            "**Probe ID:** `PROBE-003-password-spray`\n"
            "Fixture: `prober/fixtures/ssh_password_spray.log`\n"
        )
        proposal = generate_candidate_llm.maybe_build_adaptive_proposal("FINDING-PROBE-003-password-spray", finding_md)
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal["id"], "ADAPT-PROBE-003-password-spray")
        self.assertTrue(proposal["expected"]["must_alert"])


if __name__ == "__main__":
    unittest.main()
