"""High-density TUI package for Frugal V1 (Textual primary + stdlib curses fallback)."""
from __future__ import annotations

import sys

from .commands import TuiContext


def run_tui(ctx: TuiContext | None = None, *, demo: bool = False, use_curses: bool = False) -> int:
    """Launch Frugal's interactive TUI.

    Uses the rich real-time Textual TUI when `textual` is installed and `use_curses` is False;
    gracefully falls back to the stdlib curses TUI (`cli.tui.app`) otherwise, and to the
    line-oriented REPL when stdin/stdout are not a TTY.
    """
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        from ..repl.session import run_session

        return run_session()

    if not use_curses:
        try:
            from .textual_app import run_textual_tui

            return run_textual_tui(ctx=ctx, demo=demo)
        except ImportError:
            pass

    from .app import run_tui as run_curses_tui

    return run_curses_tui(ctx)


__all__ = ["run_tui"]
