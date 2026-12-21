"""Opt-in local CLI AI Interpreter for Frugal (zero API keys)."""
from __future__ import annotations

from .agent_bridge import (
    SUPPORTED_AGENTS,
    AgentResult,
    detect_installed_agents,
    invoke_local_agent,
    resolve_agent,
)
from .snapshot import SYSTEM_PROMPT, build_live_snapshot

__all__ = [
    "SUPPORTED_AGENTS",
    "SYSTEM_PROMPT",
    "AgentResult",
    "build_live_snapshot",
    "detect_installed_agents",
    "invoke_local_agent",
    "resolve_agent",
]
