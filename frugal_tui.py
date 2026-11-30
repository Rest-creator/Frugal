"""Frugal TUI — Daytona-inspired two-column terminal interface (stdlib-only).

Design language:
- Left column: monochrome shaded ASCII shield emblem fading softly at the base.
- Right column: emerald green title, crisp white tagline, dim version + live
  coverage readout, thin dim rule, and an interactive `Get started` command
  list with an emerald `> ` selector.
- Interactive arrow-key navigation (↑/↓, j/k, Enter, q/Esc) using stdlib
  `termios` + `tty`, with graceful static rendering when stdout/stdin is not
  a TTY (CI, pipes, unit tests).
"""
from __future__ import annotations

import os
import sys

VERSION = "v0.2.0"

# Monochrome shaded ASCII shield emblem (17 lines, 34 cols wide)
EMBLEM_LINES = [
    "              -######=            ",
    "          .=############=.        ",
    "       .+##################+.     ",
    "     .%######################%.   ",
    "     ####*=-............-=*####   ",
    "     ####:   .=######=.   :####   ",
    "     ####:  :##########:  :####   ",
    "     ####*  ####*==*####  *####   ",
    "     =####. ####:  :#### .####=   ",
    "      *###+ =####++####= +###*    ",
    "      .####- .*######*. -####.    ",
    "       :####=   -##-   =####:     ",
    "        .*####=.    .=####*.      ",
    "          :*#####++#####*:        ",
    "            .=%######%=.          ",
    "               :*##*:             ",
    "                 ..               ",
]

# ANSI palette (Daytona dark-terminal style: emerald accent, crisp white, dim gray)
EMERALD = "38;2;46;204;113"
WHITE_BOLD = "1;97"
WHITE = "97"
DIM = "38;2;128;128;128"
DIM_DARK = "38;2;88;88;88"
RED = "38;2;240;90;90"
AMBER = "38;2;245;190;75"


def supports_color(force: bool | None = None) -> bool:
    if force is not None:
        return force
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def style(text: str, code: str, *, color: bool | None = None) -> str:
    if not supports_color(color):
        return text
    return f"\033[{code}m{text}\033[0m"


def badge(label: str, *, color: bool | None = None) -> str:
    upper = label.upper()
    if "LOOPHOLE" in upper or "REJECTED" in upper or "ERROR" in upper or "UNAVAILABLE" in upper:
        return style(f"[{label}]", f"1;{RED}", color=color)
    if "AWAITING" in upper or "STAGED" in upper:
        return style(f"[{label}]", f"1;{AMBER}", color=color)
    if "COVERED" in upper or "PATCHED" in upper or "PASS" in upper or "READY" in upper or "OK" in upper:
        return style(f"[{label}]", f"1;{EMERALD}", color=color)
    return style(f"[{label}]", WHITE_BOLD, color=color)


def _shade_emblem_line(line: str, idx: int, total: int, *, color: bool | None = None) -> str:
    # Subtle fade at the bottom 4 lines, matching the reference mark.
    if idx >= total - 2:
        return style(line, DIM_DARK, color=color)
    if idx >= total - 4:
        return style(line, DIM, color=color)
    return style(line, WHITE, color=color)


def render_home_screen(
    menu_items: list[tuple[str, str, str]],
    selected_idx: int = 0,
    *,
    coverage_line: str = "",
    color: bool | None = None,
) -> str:
    """Render the Daytona-inspired two-column hero + Get started menu.

    menu_items: list of (action_key, command_text, hint_text)
    """
    rule = style("-" * 44, DIM_DARK, color=color)
    version_meta = f"{VERSION}  ·  {coverage_line}" if coverage_line else VERSION

    right_lines: list[str] = [
        "",
        style("Frugal", f"1;{EMERALD}", color=color),
        style("Self-learning defensive security", WHITE, color=color),
        "",
        style(version_meta, DIM, color=color),
        "",
        rule,
        "",
        style("Get started", WHITE_BOLD, color=color),
        "",
    ]

    for i, (_key, cmd_text, hint) in enumerate(menu_items):
        if i == selected_idx:
            prefix = style("> ", f"1;{EMERALD}", color=color)
            body = style(cmd_text, f"1;{EMERALD}", color=color)
            hint_part = style(f" ({hint})", EMERALD, color=color) if hint else ""
            right_lines.append(f"{prefix}{body}{hint_part}")
        else:
            body = style(cmd_text, WHITE, color=color)
            hint_part = style(f" ({hint})", DIM, color=color) if hint else ""
            right_lines.append(f"  {body}{hint_part}")

    right_lines.append("")
    right_lines.append(style("↑/↓ navigate  ·  enter select  ·  q quit", DIM_DARK, color=color))

    total_rows = max(len(EMBLEM_LINES), len(right_lines))
    pad_left = " " * len(EMBLEM_LINES[0])
    out_lines = [""]
    for row in range(total_rows):
        left = (
            _shade_emblem_line(EMBLEM_LINES[row], row, len(EMBLEM_LINES), color=color)
            if row < len(EMBLEM_LINES)
            else pad_left
        )
        right = right_lines[row] if row < len(right_lines) else ""
        out_lines.append(f"  {left}    {right}")
    out_lines.append("")
    return "\n".join(out_lines)


def _read_key() -> str:
    """Read a single keypress (including ANSI arrow escape sequences)."""
    import termios
    import tty

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            nxt = sys.stdin.read(1)
            if nxt == "[":
                code = sys.stdin.read(1)
                if code == "A":
                    return "UP"
                if code == "B":
                    return "DOWN"
            return "ESC"
        if ch in ("\r", "\n"):
            return "ENTER"
        if ch == "\x03":
            return "CTRL_C"
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def interactive_home(
    menu_items: list[tuple[str, str, str]],
    *,
    coverage_line: str = "",
) -> str | None:
    """Run the interactive two-column home menu.

    Returns the selected action_key, or None if cancelled or non-interactive.
    """
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(render_home_screen(menu_items, selected_idx=0, coverage_line=coverage_line))
        return None

    selected = 0
    try:
        sys.stdout.write("\033[?25l")  # hide cursor
        while True:
            sys.stdout.write("\033[2J\033[H")  # clear + home
            sys.stdout.write(
                render_home_screen(menu_items, selected_idx=selected, coverage_line=coverage_line) + "\n"
            )
            sys.stdout.flush()

            key = _read_key()
            if key in ("UP", "k"):
                selected = (selected - 1) % len(menu_items)
            elif key in ("DOWN", "j"):
                selected = (selected + 1) % len(menu_items)
            elif key == "ENTER":
                return menu_items[selected][0]
            elif key in ("q", "Q", "ESC", "CTRL_C"):
                return None
    finally:
        sys.stdout.write("\033[?25h")  # restore cursor
        sys.stdout.flush()


def interactive_select(title: str, items: list[tuple[str, str]]) -> str | None:
    """Minimal arrow-key picker for selecting a finding or verdict ID.

    items: list of (value, display_label).
    """
    if not items:
        return None
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return None

    selected = 0
    try:
        sys.stdout.write("\033[?25l")
        while True:
            sys.stdout.write("\033[2J\033[H")
            lines = [
                "",
                f"  {style('Frugal', f'1;{EMERALD}')}  {style('·', DIM_DARK)}  {style(title, WHITE_BOLD)}",
                f"  {style('-' * 52, DIM_DARK)}",
                "",
            ]
            for i, (_val, label) in enumerate(items):
                if i == selected:
                    lines.append(f"  {style('> ' + label, f'1;{EMERALD}')}")
                else:
                    lines.append(f"    {style(label, WHITE)}")
            lines.append("")
            lines.append(f"  {style('↑/↓ navigate  ·  enter select  ·  q cancel', DIM_DARK)}")
            sys.stdout.write("\n".join(lines) + "\n")
            sys.stdout.flush()

            key = _read_key()
            if key in ("UP", "k"):
                selected = (selected - 1) % len(items)
            elif key in ("DOWN", "j"):
                selected = (selected + 1) % len(items)
            elif key == "ENTER":
                return items[selected][0]
            elif key in ("q", "Q", "ESC", "CTRL_C"):
                return None
    finally:
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()


def interactive_multiselect(
    title: str,
    items: list[tuple[str, str, bool]],
) -> list[str] | None:
    """Daytona-style checkbox picker for selecting security tools one by one.

    items: list of (value, display_label, default_checked).
    Returns list of selected values, or None if cancelled.
    """
    if not items:
        return []
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return [val for val, _label, checked in items if checked]

    selected = 0
    checked_flags = [bool(c) for _, _, c in items]
    try:
        sys.stdout.write("\033[?25l")
        while True:
            sys.stdout.write("\033[2J\033[H")
            lines = [
                "",
                f"  {style('Frugal', f'1;{EMERALD}')}  {style('·', DIM_DARK)}  {style(title, WHITE_BOLD)}",
                f"  {style('-' * 60, DIM_DARK)}",
                "",
            ]
            for i, (_val, label, _default) in enumerate(items):
                box = style("[x]", f"1;{EMERALD}") if checked_flags[i] else style("[ ]", DIM)
                if i == selected:
                    lines.append(f"  {style('>', f'1;{EMERALD}')} {box} {style(label, f'1;{EMERALD}')}")
                else:
                    lines.append(f"    {box} {style(label, WHITE)}")
            lines.append("")
            lines.append(
                f"  {style('↑/↓ navigate  ·  space toggle  ·  a toggle all  ·  enter start scan  ·  q cancel', DIM_DARK)}"
            )
            sys.stdout.write("\n".join(lines) + "\n")
            sys.stdout.flush()

            key = _read_key()
            if key in ("UP", "k"):
                selected = (selected - 1) % len(items)
            elif key in ("DOWN", "j"):
                selected = (selected + 1) % len(items)
            elif key == " ":
                checked_flags[selected] = not checked_flags[selected]
            elif key in ("a", "A"):
                new_val = not all(checked_flags)
                checked_flags = [new_val] * len(items)
            elif key == "ENTER":
                return [items[i][0] for i in range(len(items)) if checked_flags[i]]
            elif key in ("q", "Q", "ESC", "CTRL_C"):
                return None
    finally:
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()
