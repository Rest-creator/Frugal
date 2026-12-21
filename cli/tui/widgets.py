"""Rounded box-drawing widgets, scrollable tables, modals & `/` autocomplete.

Provides both pure-string builders (unit-testable without a TTY) and safe
`curses` drawing primitives that guard against bottom-right corner errors.
"""
from __future__ import annotations

import curses
from typing import Sequence

SLASH_SPEC: tuple[tuple[str, str], ...] = (
    ("/target", "show | set <url/host/cidr> | verify <target>"),
    ("/probe", "once | start [sec] | stop | status | reset-breaker"),
    ("/incidents", "open | mitigated | all | <INC-id>"),
    ("/arsenal", "list | show <item_id>"),
    ("/upgrades", "list | eval <REQ-id> [--deterministic] | inspect <VID>"),
    ("/approve", "<VERDICT-id> [notes]"),
    ("/deploy", "<VERDICT-id>"),
    ("/rollback", "<DEPLOY-id>"),
    ("/status", "refresh status & IEM integrity"),
    ("/help", "open command reference modal"),
    ("/quit", "exit Frugal TUI"),
)


def fit_text(text: str, width: int, *, pad: bool = True) -> str:
    """Truncate or pad `text` safely to exact column `width`."""
    if width <= 0:
        return ""
    clean = text.replace("\n", " ").replace("\r", " ")
    if len(clean) > width:
        if width == 1:
            return clean[:1]
        return clean[: width - 1] + "…"
    return clean.ljust(width) if pad else clean


def build_rounded_box(
    title: str,
    body_lines: Sequence[str],
    width: int,
    height: int,
    *,
    right_hint: str = "",
) -> list[str]:
    """Render a rounded Unicode box (`╭─╮│╰─╯`) as a list of fixed-width strings."""
    w = max(6, width)
    h = max(3, height)
    inner_w = w - 2

    # Top border: ╭─[ TITLE ]───[ HINT ]─╮
    left_seg = f"─[ {title} ]" if title else ""
    right_seg = f"[ {right_hint} ]─" if right_hint else ""
    if len(left_seg) + len(right_seg) > inner_w:
        right_seg = ""
    if len(left_seg) > inner_w:
        left_seg = left_seg[:inner_w]
    fill_n = max(0, inner_w - len(left_seg) - len(right_seg))
    top = "╭" + left_seg + ("─" * fill_n) + right_seg + "╮"

    inner_h = h - 2
    rows: list[str] = [top]
    for i in range(inner_h):
        raw = body_lines[i] if i < len(body_lines) else ""
        rows.append("│" + fit_text(raw, inner_w) + "│")
    rows.append("╰" + ("─" * inner_w) + "╯")
    return rows


def match_slash_autocomplete(prefix: str, *, extra_ids: Sequence[str] = ()) -> list[tuple[str, str]]:
    """Return matching `(token, hint)` entries for an interactive `/` command buffer."""
    stripped = prefix.lstrip()
    if not stripped.startswith("/"):
        return []
    parts = stripped.split()
    if len(parts) <= 1 and not stripped.endswith(" "):
        q = parts[0].lower() if parts else "/"
        return [(cmd, hint) for cmd, hint in SLASH_SPEC if cmd.startswith(q)]

    cmd = parts[0].lower()
    arg_prefix = "" if stripped.endswith(" ") else parts[-1]
    sub_hints: dict[str, list[tuple[str, str]]] = {
        "/target": [("show", "view scope.json"), ("set", "add host/CIDR/URL"), ("verify", "check target")],
        "/probe": [("once", "single pass"), ("start", "continuous background"), ("stop", "pause prober"), ("status", "loop state"), ("reset-breaker", "reset tripped breaker")],
        "/incidents": [("open", "open incidents"), ("mitigated", "mitigated"), ("all", "all incidents")],
        "/arsenal": [("list", "all items"), ("show", "inspect item")],
        "/upgrades": [("list", "pending requests"), ("eval", "run IGM + 4-gate IEM"), ("inspect", "view verdict")],
    }
    pool = list(sub_hints.get(cmd, []))
    for eid in extra_ids:
        pool.append((eid, "id"))
    return [(tok, desc) for tok, desc in pool if tok.lower().startswith(arg_prefix.lower())][:8]


def apply_tab_completion(cmd_buf: str, *, extra_ids: Sequence[str] = ()) -> str:
    """Apply the top `/` autocomplete match to `cmd_buf`, preserving earlier tokens."""
    matches = match_slash_autocomplete(cmd_buf, extra_ids=extra_ids)
    if not matches:
        return cmd_buf
    tok = matches[0][0]
    if tok.startswith("/"):
        return tok + " "
    if cmd_buf.endswith(" "):
        return cmd_buf + tok + " "
    return cmd_buf.rsplit(" ", 1)[0] + " " + tok + " "


def window_slice(total: int, selected: int, visible: int) -> tuple[int, int, int]:
    """Return `(clamped_selected, start, end)` keeping `selected` inside a `visible`-row window."""
    if total <= 0 or visible <= 0:
        return 0, 0, 0
    clamped = max(0, min(selected, total - 1))
    start = max(0, clamped - visible + 1)
    end = min(total, start + visible)
    return clamped, start, end


def modal_slice(lines: Sequence[str], scroll: int, visible: int) -> tuple[list[str], int, str]:
    """Return `(visible_lines, clamped_scroll, right_hint)` for a scrollable modal body."""
    total = len(lines)
    if visible <= 0 or total == 0:
        return [], 0, "Esc/Enter: close"
    max_scroll = max(0, total - visible)
    clamped = max(0, min(scroll, max_scroll))
    shown = list(lines[clamped : clamped + visible])
    if max_scroll > 0:
        hint = f"{clamped + 1}-{clamped + len(shown)}/{total} · ↑↓:scroll Esc:close"
    else:
        hint = "Esc/Enter: close"
    return shown, clamped, hint


def format_gate_bar(verdict: dict | None, width: int) -> str:
    """Compact single-line 4-Gate IEM Safety Pipeline summary."""
    gates = [
        ("GATE-1-STATIC-SAFETY", "1:AST"),
        ("GATE-2-SCOPE-ALLOWLIST", "2:Scope"),
        ("GATE-3-BLAST-RADIUS-LIVENESS", "3:Sandbox"),
        ("GATE-4-SIGNAL-QUALITY", "4:Signal"),
    ]
    if verdict is None:
        raw = " ".join(f"[·{lbl}]" for _, lbl in gates) + " -> [Human]"
        return fit_text(raw, width, pad=False)

    by_id = {g.get("test_id"): g for g in verdict.get("benchmark_results", [])}
    segs: list[str] = []
    for gid, lbl in gates:
        g = by_id.get(gid)
        sym = "·" if g is None else ("✓" if g.get("pass") else "✖")
        segs.append(f"[{sym}{lbl}]")
    tail = "[⏳Human]" if verdict.get("verdict") == "approved_for_human_review" else "[✖Reject]"
    return fit_text(" ".join(segs) + " -> " + tail, width, pad=False)


def safe_addstr(win, y: int, x: int, text: str, attr: int = 0) -> None:
    """Write text to a curses window without crashing on boundary/corner writes."""
    max_y, max_x = win.getmaxyx()
    if y < 0 or y >= max_y or x >= max_x:
        return
    avail = max_x - x
    if y == max_y - 1:
        avail -= 1  # avoid bottom-right cell scroll exception in curses
    if avail <= 0:
        return
    try:
        win.addnstr(y, x, text, avail, attr)
    except curses.error:
        pass


def draw_box(
    win,
    y: int,
    x: int,
    h: int,
    w: int,
    title: str,
    *,
    right_hint: str = "",
    border_attr: int = 0,
    title_attr: int = 0,
) -> None:
    """Draw a rounded `╭─╮│╰─╯` border box directly onto a curses window."""
    if h < 3 or w < 6:
        return
    inner_w = w - 2
    left_seg = f"─[ {title} ]" if title else ""
    right_seg = f"[ {right_hint} ]─" if right_hint else ""
    if len(left_seg) + len(right_seg) > inner_w:
        right_seg = ""
    if len(left_seg) > inner_w:
        left_seg = left_seg[:inner_w]
    fill_n = max(0, inner_w - len(left_seg) - len(right_seg))

    safe_addstr(win, y, x, "╭", border_attr)
    if left_seg:
        safe_addstr(win, y, x + 1, "─", border_attr)
        safe_addstr(win, y, x + 2, left_seg[1:], title_attr or border_attr)
    safe_addstr(win, y, x + 1 + len(left_seg), "─" * fill_n, border_attr)
    if right_seg:
        safe_addstr(win, y, x + 1 + len(left_seg) + fill_n, right_seg, border_attr)
    safe_addstr(win, y, x + w - 1, "╮", border_attr)

    for row in range(1, h - 1):
        safe_addstr(win, y + row, x, "│", border_attr)
        safe_addstr(win, y + row, x + 1, " " * inner_w, 0)
        safe_addstr(win, y + row, x + w - 1, "│", border_attr)

    safe_addstr(win, y + h - 1, x, "╰" + ("─" * inner_w) + "╯", border_attr)


def draw_modal(
    win,
    title: str,
    lines: Sequence[str],
    *,
    scroll: int = 0,
    border_attr: int = 0,
    title_attr: int = 0,
    text_attr: int = 0,
) -> int:
    """Draw a centered scrollable modal overlay box; returns clamped scroll offset."""
    max_y, max_x = win.getmaxyx()
    mw = min(max_x - 6, max(56, int(max_x * 0.76)))
    mh = min(max_y - 4, max(10, len(lines) + 4))
    my = max(1, (max_y - mh) // 2)
    mx = max(2, (max_x - mw) // 2)
    visible = max(1, mh - 2)
    shown, clamped, hint = modal_slice(lines, scroll, visible)
    draw_box(win, my, mx, mh, mw, title, right_hint=hint, border_attr=border_attr, title_attr=title_attr)
    inner_w = mw - 4
    for idx in range(visible):
        line = shown[idx] if idx < len(shown) else ""
        safe_addstr(win, my + 1 + idx, mx + 2, fit_text(line, inner_w), text_attr)
    return clamped


def draw_autocomplete_popup(
    win,
    bottom_y: int,
    x: int,
    matches: Sequence[tuple[str, str]],
    *,
    border_attr: int = 0,
    cmd_attr: int = 0,
    hint_attr: int = 0,
) -> None:
    """Draw an inline autocomplete popup right above the prompt bar."""
    if not matches:
        return
    max_y, max_x = win.getmaxyx()
    shown = list(matches[:7])
    pw = min(max_x - x - 2, 68)
    ph = len(shown) + 2
    py = max(1, bottom_y - ph)
    draw_box(win, py, x, ph, pw, "Tab: complete", border_attr=border_attr, title_attr=cmd_attr)
    for i, (tok, desc) in enumerate(shown):
        left = fit_text(tok, 18)
        right = fit_text(desc, max(0, pw - 23))
        safe_addstr(win, py + 1 + i, x + 2, left, cmd_attr)
        safe_addstr(win, py + 1 + i, x + 21, right, hint_attr)
