"""Local CLI AI Agent Bridge for Frugal's opt-in AI Interpreter (zero API keys).

Rides strictly on already-authenticated coding agent CLIs installed on `PATH`:
  - `claude` (Claude Code CLI: `-p --safe-mode --tools "" --output-format text`)
  - `agy`    (Antigravity CLI: `--print --sandbox --disable-slash-commands --output-format text`)
  - `codex`  (Codex CLI: `exec --sandbox read-only --ephemeral --output-last-message`)
  - `gemini` (Gemini CLI: `-p "" --approval-mode plan --output-format text`)

Every invocation runs in a fresh empty temporary working directory with
enclosing-session env vars stripped, read-only/tool-less flags enforced,
configurable timeout (default 45s), and cooperative `threading.Event` cancellation.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402

SUPPORTED_AGENTS: tuple[str, ...] = ("claude", "agy", "codex", "gemini")

STRIPPED_ENV_VARS: tuple[str, ...] = (
    "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD",
    "CLAUDE_CODE_SIMPLE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_SSE_PORT",
    "CLAUDE_ENV_FILE",
    "CLAUDE_PROJECT_DIR",
    "CLAUDECODE",
    "OLDPWD",
)


@dataclass(frozen=True)
class AgentResult:
    ok: bool
    agent: str
    text: str
    error: str | None = None
    elapsed_s: float = 0.0
    cancelled: bool = False
    timed_out: bool = False


def build_isolated_env(cwd: str, base: dict[str, str] | None = None) -> dict[str, str]:
    """Preserve local CLI auth/session login while stripping enclosing agent env vars."""
    env = dict(base if base is not None else os.environ)
    for key in STRIPPED_ENV_VARS:
        env.pop(key, None)
    env["PWD"] = cwd
    return env


def detect_installed_agents() -> list[dict[str, str]]:
    """Return installed local AI CLIs detected on `PATH` without invoking them."""
    found: list[dict[str, str]] = []
    for name in SUPPORTED_AGENTS:
        path = shutil.which(name)
        if path:
            found.append({"name": name, "path": path})
    return found


def resolve_agent(configured: str | None = None) -> tuple[str | None, str]:
    """Resolve active local CLI agent name and binary path (or actionable error)."""
    choice = (configured or config.AI_AGENT or "auto").strip().lower()
    valid = ("auto",) + SUPPORTED_AGENTS
    if choice not in valid:
        return (
            None,
            f"Unsupported ai_agent '{choice}'. Set ai_agent to one of: {', '.join(valid)} "
            f"in {config.FRUGAL_CONFIG_DIR / 'config.toml'}.",
        )

    if choice != "auto":
        path = shutil.which(choice)
        if path:
            return choice, path
        return (
            None,
            f"Configured ai_agent='{choice}' was not found on PATH. "
            f"Install `{choice}` or set `ai_agent = \"auto\"` in {config.FRUGAL_CONFIG_DIR / 'config.toml'}. "
            f"Supported CLIs: {', '.join(SUPPORTED_AGENTS)}.",
        )

    for cand in SUPPORTED_AGENTS:
        path = shutil.which(cand)
        if path:
            return cand, path

    return (
        None,
        "No supported local AI CLI found on PATH. "
        f"Install and sign into one of: {', '.join(SUPPORTED_AGENTS)} "
        f"(e.g., Claude Code `claude` or Antigravity `agy`), or configure `ai_agent` in "
        f"{config.FRUGAL_CONFIG_DIR / 'config.toml'}.",
    )


def build_agent_command(
    agent: str,
    binary: str,
    *,
    system_prompt: str,
    out_file: Path | None = None,
) -> tuple[list[str], bool]:
    """Return `(argv, prepend_system_to_stdin)` for non-interactive read-only execution."""
    if agent == "claude":
        return (
            [
                binary,
                "-p",
                "--safe-mode",
                "--setting-sources", "",
                "--no-session-persistence",
                "--disable-slash-commands",
                "--strict-mcp-config",
                "--tools", "",
                "--output-format", "text",
                "--system-prompt", system_prompt,
            ],
            False,
        )
    if agent == "agy":
        return (
            [
                binary,
                "--print",
                "--sandbox",
                "--disable-slash-commands",
                "--output-format", "text",
            ],
            True,
        )
    if agent == "codex":
        cmd = [
            binary,
            "exec",
            "--sandbox", "read-only",
            "--ephemeral",
            "--skip-git-repo-check",
            "--ignore-user-config",
        ]
        if out_file is not None:
            cmd.extend(["--output-last-message", str(out_file)])
        cmd.append("-")
        return cmd, True
    if agent == "gemini":
        return (
            [
                binary,
                "-p", "",
                "--approval-mode", "plan",
                "--output-format", "text",
            ],
            True,
        )
    raise ValueError(f"Unsupported agent: {agent}")


def _terminate_proc(proc: subprocess.Popen[str]) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=2.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass


def invoke_local_agent(
    system_prompt: str,
    user_prompt: str,
    *,
    agent: str | None = None,
    timeout_s: int | None = None,
    cancel_event: threading.Event | None = None,
) -> AgentResult:
    """Invoke a local authenticated CLI agent in print/stdout-only read-only mode."""
    t0 = time.monotonic()
    resolved_agent, resolved_path_or_err = resolve_agent(agent)
    if not resolved_agent:
        return AgentResult(
            ok=False,
            agent=agent or config.AI_AGENT or "auto",
            text="",
            error=resolved_path_or_err,
            elapsed_s=0.0,
        )

    eff_timeout = max(5, int(timeout_s if timeout_s is not None else config.AI_TIMEOUT_S))

    with tempfile.TemporaryDirectory(prefix=f"frugal-ai-{resolved_agent}-") as tmp_dir:
        out_file = Path(tmp_dir) / "last_message.txt"
        cmd, prepend_sys = build_agent_command(
            resolved_agent,
            resolved_path_or_err,
            system_prompt=system_prompt,
            out_file=out_file,
        )
        stdin_payload = f"{system_prompt}\n\n{user_prompt}" if prepend_sys else user_prompt
        env = build_isolated_env(tmp_dir)

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=tmp_dir,
                env=env,
            )
        except OSError as exc:
            return AgentResult(
                ok=False,
                agent=resolved_agent,
                text="",
                error=f"Failed to launch `{resolved_agent}`: {exc}",
                elapsed_s=round(time.monotonic() - t0, 2),
            )

        # Write prompt and close stdin so the CLI runs cleanly to EOF
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []

        def _drain_stream(stream, bucket: list[str]) -> None:
            try:
                if stream is not None:
                    bucket.append(stream.read())
            except Exception:
                pass

        t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, stdout_chunks), daemon=True)
        t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, stderr_chunks), daemon=True)
        t_out.start()
        t_err.start()

        try:
            if proc.stdin is not None:
                proc.stdin.write(stdin_payload)
                proc.stdin.close()
        except BrokenPipeError:
            pass
        except OSError:
            pass

        deadline = t0 + eff_timeout
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                _terminate_proc(proc)
                t_out.join(timeout=0.5)
                t_err.join(timeout=0.5)
                return AgentResult(
                    ok=False,
                    agent=resolved_agent,
                    text="",
                    error="Cancelled.",
                    elapsed_s=round(time.monotonic() - t0, 2),
                    cancelled=True,
                )
            if time.monotonic() >= deadline:
                _terminate_proc(proc)
                t_out.join(timeout=0.5)
                t_err.join(timeout=0.5)
                return AgentResult(
                    ok=False,
                    agent=resolved_agent,
                    text="",
                    error=f"`{resolved_agent}` timed out after {eff_timeout}s. Press `r` to retry.",
                    elapsed_s=round(time.monotonic() - t0, 2),
                    timed_out=True,
                )
            time.sleep(0.1)

        t_out.join(timeout=1.5)
        t_err.join(timeout=1.5)
        elapsed = round(time.monotonic() - t0, 2)
        stdout_text = "".join(stdout_chunks).strip()
        stderr_text = "".join(stderr_chunks).strip()

        if proc.returncode != 0:
            raw_err = (stderr_text or stdout_text or f"exited with code {proc.returncode}").strip()
            low = raw_err.lower()
            if any(k in low for k in ("quota", "rate limit", "429", "capacity", "limit reached")):
                summary = f"`{resolved_agent}` hit a rate/quota limit: {raw_err.splitlines()[-1][:180]}"
            elif any(k in low for k in ("login", "auth", "unauthenticated", "sign in")):
                summary = f"`{resolved_agent}` is not authenticated locally: {raw_err.splitlines()[-1][:180]}"
            else:
                summary = f"`{resolved_agent}` exited {proc.returncode}: {raw_err.splitlines()[-1][:180]}"
            return AgentResult(ok=False, agent=resolved_agent, text="", error=summary, elapsed_s=elapsed)

        final_text = out_file.read_text(encoding="utf-8").strip() if (resolved_agent == "codex" and out_file.exists()) else stdout_text
        if not final_text:
            return AgentResult(
                ok=False,
                agent=resolved_agent,
                text="",
                error=f"`{resolved_agent}` returned an empty response.",
                elapsed_s=elapsed,
            )

        return AgentResult(ok=True, agent=resolved_agent, text=final_text, error=None, elapsed_s=elapsed)
