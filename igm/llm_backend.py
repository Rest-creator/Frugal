"""Multi-provider LLM backend for Frugal IGM (V2 — stdlib-only).

Supports the operator's subscribed local CLI agents with Harvey-style
tool-less / sandboxed isolation, plus the direct Anthropic HTTP API:

  - `claude`        : Subscribed Claude Code CLI (`claude -p --safe-mode ...`)
  - `codex`         : Subscribed ChatGPT/Codex CLI (`codex exec --sandbox read-only ...`)
  - `agy`           : Subscribed Antigravity CLI (`agy --print --sandbox ...`)
  - `anthropic_api` : Direct Anthropic Messages API (`ANTHROPIC_API_KEY`)
  - `auto`          : Selects the first ready provider in order:
                      claude -> codex -> agy -> anthropic_api

Security boundary (modeled on Harvey's `claude_runtime.py` and `codex.py`):
Because IGM prompts carry untrusted log excerpts and findings, every CLI
invocation runs inside a fresh, empty temporary working directory with
enclosing-session environment variables stripped, slash commands/skills
disabled, and no write/exec tools enabled. A named provider ALWAYS fails
closed if its binary or isolation flags are missing — it never silently
falls back to an unisolated call or another provider.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

API_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_API_MODEL = "claude-sonnet-5-5"
DEFAULT_TIMEOUT_SECONDS = 180

SUPPORTED_PROVIDERS = ("claude", "codex", "agy", "anthropic_api", "auto")
AUTO_ORDER = ("claude", "codex", "agy", "anthropic_api")

CLAUDE_REQUIRED_FLAGS = (
    "--safe-mode",
    "--setting-sources",
    "--no-session-persistence",
    "--disable-slash-commands",
    "--strict-mcp-config",
    "--tools",
    "--output-format",
    "--system-prompt",
)

CODEX_REQUIRED_FLAGS = (
    "--sandbox",
    "--ephemeral",
    "--skip-git-repo-check",
    "--ignore-user-config",
    "--output-last-message",
)

AGY_REQUIRED_FLAGS = (
    "--print",
    "--sandbox",
    "--disable-slash-commands",
    "--output-format",
)

STRIPPED_ENV_VARS = (
    "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD",
    "CLAUDE_CODE_SIMPLE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_SSE_PORT",
    "CLAUDE_ENV_FILE",
    "CLAUDE_PROJECT_DIR",
    "CLAUDECODE",
    "OLDPWD",
)


class LLMBackendError(RuntimeError):
    """Raised when the configured LLM backend cannot run safely."""


def build_isolated_env(cwd: str, base: dict[str, str] | None = None) -> dict[str, str]:
    """Copy operator environment (preserving subscription logins) while
    stripping enclosing-session variables and pointing PWD at the temp dir."""
    env = dict(base if base is not None else os.environ)
    for key in STRIPPED_ENV_VARS:
        env.pop(key, None)
    env["PWD"] = cwd
    return env


def _verify_cli_flags(binary: str, help_args: list[str], required_flags: tuple[str, ...], label: str) -> None:
    try:
        proc = subprocess.run(
            [binary, *help_args],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LLMBackendError(f"{label} preflight failed ({binary}): {exc}") from exc

    help_text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    missing = [flag for flag in required_flags if flag not in help_text]
    if missing:
        raise LLMBackendError(
            f"{label} CLI ({binary}) is missing required isolation flags: {', '.join(missing)}. "
            "Refusing to run an unisolated call."
        )


def check_provider_ready(provider: str) -> tuple[bool, str]:
    """Return (ready, reason) without sending any prompt or consuming quota."""
    if provider == "claude":
        binary = shutil.which("claude")
        if not binary:
            return False, "claude CLI not found on PATH"
        try:
            _verify_cli_flags(binary, ["--help"], CLAUDE_REQUIRED_FLAGS, "Claude")
            return True, binary
        except LLMBackendError as exc:
            return False, str(exc)

    if provider == "codex":
        binary = shutil.which("codex")
        if not binary:
            return False, "codex CLI not found on PATH"
        try:
            _verify_cli_flags(binary, ["exec", "--help"], CODEX_REQUIRED_FLAGS, "Codex")
            return True, binary
        except LLMBackendError as exc:
            return False, str(exc)

    if provider == "agy":
        binary = shutil.which("agy")
        if not binary:
            return False, "agy CLI not found on PATH"
        try:
            _verify_cli_flags(binary, ["--help"], AGY_REQUIRED_FLAGS, "Antigravity (agy)")
            return True, binary
        except LLMBackendError as exc:
            return False, str(exc)

    if provider == "anthropic_api":
        if os.environ.get("ANTHROPIC_API_KEY"):
            return True, "ANTHROPIC_API_KEY configured"
        return False, "ANTHROPIC_API_KEY is not set"

    return False, f"Unknown provider: {provider}"


def resolve_provider(provider: str | None = None) -> str:
    chosen = (provider or os.environ.get("IGM_PROVIDER") or "auto").strip().lower()
    if chosen not in SUPPORTED_PROVIDERS:
        raise LLMBackendError(
            f"Unsupported IGM_PROVIDER '{chosen}'. Supported: {', '.join(SUPPORTED_PROVIDERS)}"
        )
    if chosen != "auto":
        return chosen

    reasons = []
    for candidate in AUTO_ORDER:
        ok, detail = check_provider_ready(candidate)
        if ok:
            return candidate
        reasons.append(f"{candidate}: {detail}")

    raise LLMBackendError(
        "IGM_PROVIDER=auto could not find any ready provider:\n  - " + "\n  - ".join(reasons)
    )


def _build_claude_cmd(binary: str, system: str, model: str | None = None) -> list[str]:
    cmd = [
        binary,
        "-p",
        "--safe-mode",
        "--setting-sources", "",
        "--no-session-persistence",
        "--disable-slash-commands",
        "--strict-mcp-config",
        "--tools", "",
        "--output-format", "text",
        "--system-prompt", system,
    ]
    if model:
        cmd.extend(["--model", model])
    return cmd


def _build_codex_cmd(binary: str, out_file: Path, model: str | None = None) -> list[str]:
    cmd = [
        binary,
        "exec",
        "--sandbox", "read-only",
        "--ephemeral",
        "--skip-git-repo-check",
        "--ignore-user-config",
        "--output-last-message", str(out_file),
    ]
    if model:
        cmd.extend(["--model", model])
    cmd.append("-")
    return cmd


def _build_agy_cmd(binary: str, model: str | None = None) -> list[str]:
    cmd = [
        binary,
        "--print",
        "--sandbox",
        "--disable-slash-commands",
        "--output-format", "text",
    ]
    if model:
        cmd.extend(["--model", model])
    return cmd


def _call_claude_cli(system: str, user_prompt: str, model: str | None, timeout: int) -> tuple[str, str]:
    binary = shutil.which("claude")
    if not binary:
        raise LLMBackendError("claude CLI not found on PATH.")
    _verify_cli_flags(binary, ["--help"], CLAUDE_REQUIRED_FLAGS, "Claude")

    cmd = _build_claude_cmd(binary, system=system, model=model)
    with tempfile.TemporaryDirectory(prefix="frugal-igm-claude-") as tmp_dir:
        env = build_isolated_env(tmp_dir)
        try:
            proc = subprocess.run(
                cmd,
                input=user_prompt,
                capture_output=True,
                text=True,
                cwd=tmp_dir,
                env=env,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LLMBackendError(f"Claude CLI execution failed: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise LLMBackendError(f"Claude CLI exited with code {proc.returncode}: {detail[:500]}")

    text = (proc.stdout or "").strip()
    if not text:
        raise LLMBackendError("Claude CLI returned an empty response.")
    return text, f"claude-cli:{model or 'default'}"


def _call_codex_cli(system: str, user_prompt: str, model: str | None, timeout: int) -> tuple[str, str]:
    binary = shutil.which("codex")
    if not binary:
        raise LLMBackendError("codex CLI not found on PATH.")
    _verify_cli_flags(binary, ["exec", "--help"], CODEX_REQUIRED_FLAGS, "Codex")

    combined = f"{system}\n\n{user_prompt}"
    with tempfile.TemporaryDirectory(prefix="frugal-igm-codex-") as tmp_dir:
        out_file = Path(tmp_dir) / "last_message.txt"
        cmd = _build_codex_cmd(binary, out_file=out_file, model=model)
        env = build_isolated_env(tmp_dir)
        try:
            proc = subprocess.run(
                cmd,
                input=combined,
                capture_output=True,
                text=True,
                cwd=tmp_dir,
                env=env,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LLMBackendError(f"Codex CLI execution failed: {exc}") from exc

        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise LLMBackendError(f"Codex CLI exited with code {proc.returncode}: {detail[:500]}")

        text = out_file.read_text().strip() if out_file.exists() else (proc.stdout or "").strip()

    if not text:
        raise LLMBackendError("Codex CLI returned an empty response.")
    return text, f"codex-cli:{model or 'default'}"


def _call_agy_cli(system: str, user_prompt: str, model: str | None, timeout: int) -> tuple[str, str]:
    binary = shutil.which("agy")
    if not binary:
        raise LLMBackendError("agy CLI not found on PATH.")
    _verify_cli_flags(binary, ["--help"], AGY_REQUIRED_FLAGS, "Antigravity (agy)")

    combined = f"{system}\n\n{user_prompt}"
    cmd = _build_agy_cmd(binary, model=model)
    with tempfile.TemporaryDirectory(prefix="frugal-igm-agy-") as tmp_dir:
        env = build_isolated_env(tmp_dir)
        try:
            proc = subprocess.run(
                cmd,
                input=combined,
                capture_output=True,
                text=True,
                cwd=tmp_dir,
                env=env,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LLMBackendError(f"Antigravity (agy) CLI execution failed: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise LLMBackendError(f"Antigravity (agy) CLI exited with code {proc.returncode}: {detail[:500]}")

    text = (proc.stdout or "").strip()
    if not text:
        raise LLMBackendError("Antigravity (agy) CLI returned an empty response.")
    return text, f"agy-cli:{model or 'default'}"


def _call_anthropic_api(system: str, user_prompt: str, model: str | None, max_tokens: int, timeout: int) -> tuple[str, str]:
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise LLMBackendError(
            "ANTHROPIC_API_KEY is not set. IGM's anthropic_api path requires it; "
            "refusing to fabricate a response."
        )

    use_model = model or DEFAULT_API_MODEL
    payload = json.dumps({
        "model": use_model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": [{"role": "user", "content": user_prompt}],
    }).encode("utf-8")

    req = urllib.request.Request(
        API_URL,
        data=payload,
        method="POST",
        headers={
            "content-type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": ANTHROPIC_VERSION,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        raise LLMBackendError(f"Anthropic API error {e.code}: {detail}") from e
    except urllib.error.URLError as e:
        raise LLMBackendError(f"Could not reach Anthropic API: {e}") from e

    try:
        text = "".join(block["text"] for block in body["content"] if block.get("type") == "text")
    except (KeyError, TypeError) as e:
        raise LLMBackendError(f"Unexpected response shape from Anthropic API: {body}") from e

    return text, f"anthropic-api:{use_model}"


def call_llm(
    system: str,
    user_prompt: str,
    provider: str | None = None,
    model: str | None = None,
    max_tokens: int = 4096,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[str, str]:
    """Call the selected isolated LLM backend and return (response_text, provider_label)."""
    resolved = resolve_provider(provider)
    use_model = model or os.environ.get("IGM_MODEL") or None

    if resolved == "claude":
        return _call_claude_cli(system, user_prompt, model=use_model, timeout=timeout)
    if resolved == "codex":
        return _call_codex_cli(system, user_prompt, model=use_model, timeout=timeout)
    if resolved == "agy":
        return _call_agy_cli(system, user_prompt, model=use_model, timeout=timeout)
    if resolved == "anthropic_api":
        return _call_anthropic_api(system, user_prompt, model=use_model, max_tokens=max_tokens, timeout=timeout)

    raise LLMBackendError(f"Unhandled provider: {resolved}")


def call_claude(
    system: str,
    user_prompt: str,
    model: str | None = None,
    max_tokens: int = 4096,
) -> str:
    """Backwards-compatible helper used by V1 callers."""
    text, _ = call_llm(
        system=system,
        user_prompt=user_prompt,
        provider=os.environ.get("IGM_PROVIDER", "anthropic_api"),
        model=model,
        max_tokens=max_tokens,
    )
    return text
