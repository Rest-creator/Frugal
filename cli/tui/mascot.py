"""Animated Frugal Security Sentinel Avatar & Claude-style status ticker.

Stdlib-only. Provides a compact 3-line dancing terminal mascot (idle watchful
blink vs. energetic multi-frame probing/IGM/IEM animation), rotating playful
security status phrases, elapsed timer formatting, and active-tool badges.
"""
from __future__ import annotations

import time

ACTIVE_FRAMES: tuple[tuple[str, str, str], ...] = (
    ("╭(•̀ᴗ•́)╮⚡", " /|▓|\\ ", "  / \\  "),
    ("╰(•̀ᴗ•́)╯✦", " \\|▓|/ ", "  | |  "),
    ("╭(◉_◉)╮⚡", "  |▓|  ", " /   \\ "),
    ("╰(•̀ᴗ•́)╯✧", " /|▓|\\ ", "  | |  "),
)

IDLE_FRAMES: tuple[tuple[str, str, str], ...] = (
    ("╭(·_·)╮ ", "  |░|  ", "  / \\  "),
    ("╭(·_·)╮ ", "  |░|  ", "  / \\  "),
    ("╭(·_·)╮ ", "  |░|  ", "  / \\  "),
    ("╭(-_-)╮ ", "  |░|  ", "  / \\  "),
)

PHASE_PHRASES: dict[str, tuple[str, ...]] = {
    "probing": (
        "Rattling digital doorknobs...",
        "Poking TLS handshakes...",
        "Sniffing shadow endpoints...",
        "Testing rate-limit reflexes...",
        "Probing header armor...",
        "Mapping attack surface...",
    ),
    "igm": (
        "Brewing fresh probe vectors...",
        "Architecting sharper angles...",
        "Synthesizing candidate logic...",
    ),
    "iem": (
        "Sandboxing candidate in quarantine...",
        "Stress-testing blast radius...",
        "Auditing AST guardrails...",
    ),
    "idle": (
        "Watching perimeter · ready on your mark",
    ),
}

FIRING_SPINNERS: tuple[str, ...] = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")


def get_avatar_frames(phase: str, tick: int) -> tuple[str, str, str]:
    """Return the 3-line sprite for the given phase and animation tick."""
    is_active = phase in ("probing", "igm", "iem")
    if is_active:
        # Step ~every 2 ticks at 10 FPS -> ~5 FPS dance
        return ACTIVE_FRAMES[(tick // 2) % len(ACTIVE_FRAMES)]
    # Gentle blink every ~15 ticks when idle
    return IDLE_FRAMES[(tick // 12) % len(IDLE_FRAMES)]


def get_status_phrase(phase: str, tick: int) -> str:
    """Return a rotating phase-specific playful status phrase."""
    phrases = PHASE_PHRASES.get(phase, PHASE_PHRASES["idle"])
    if len(phrases) == 1:
        return phrases[0]
    # Rotate phrase roughly every 2.5 seconds at 10 FPS
    return phrases[(tick // 25) % len(phrases)]


def format_elapsed(started_at: float | None, now: float | None = None) -> str:
    """Format elapsed duration like `[4.2s]`."""
    if started_at is None:
        return ""
    cur = time.monotonic() if now is None else now
    secs = max(0.0, cur - started_at)
    return f"[{secs:.1f}s]"


def render_mascot_block(
    phase: str,
    tick: int,
    *,
    started_at: float | None = None,
    subtitle: str = "",
    now: float | None = None,
) -> list[str]:
    """Render 3 compact lines combining the sprite, status phrase, timer & subtitle."""
    sprite = get_avatar_frames(phase, tick)
    phrase = get_status_phrase(phase, tick)
    timer = format_elapsed(started_at, now=now) if phase != "idle" else ""
    line0 = f"{sprite[0]}  {phrase} {timer}".rstrip()
    line1 = f"{sprite[1]}  {subtitle}" if subtitle else sprite[1]
    line2 = f"{sprite[2]}  phase: {phase.upper()}" if phase != "idle" else f"{sprite[2]}  o:once  p:auto  /:cmd"
    return [line0, line1, line2]


def format_active_arsenal_row(
    item_id: str,
    source: str,
    *,
    is_active: bool,
    step_label: str = "",
    tick: int = 0,
) -> str:
    """Format an Arsenal pane row with live firing spinner when active."""
    if is_active:
        spin = FIRING_SPINNERS[tick % len(FIRING_SPINNERS)]
        suffix = f" · {step_label}" if step_label else ""
        return f"▶ {spin} [FIRING] {item_id}{suffix}"
    return f"  [ARS] {item_id} ({source[:3]})"
