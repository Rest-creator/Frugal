"""2x4 Unicode Braille sub-pixel graphing (U+2800..U+28FF) & segmented meters.

Stdlib-only. Maps each character cell to a 2-column x 4-row dot grid using the
standard Unicode Braille bitmask:
  col 0: bits 0x01, 0x02, 0x04, 0x40 (rows 0..3)
  col 1: bits 0x08, 0x10, 0x20, 0x80 (rows 0..3)
"""
from __future__ import annotations

BRAILLE_BASE = 0x2800
DOT_BITS = (
    (0x01, 0x08),  # row 0 (top)
    (0x02, 0x10),  # row 1
    (0x04, 0x20),  # row 2
    (0x40, 0x80),  # row 3 (bottom)
)
BLOCK_EIGHTHS = (" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█")


class BrailleCanvas:
    """2x4 sub-pixel Braille canvas of `cols x rows` terminal characters."""

    def __init__(self, cols: int, rows: int) -> None:
        self.cols = max(1, cols)
        self.rows = max(1, rows)
        self.px_w = self.cols * 2
        self.px_h = self.rows * 4
        self._grid: list[list[int]] = [[0] * self.cols for _ in range(self.rows)]

    def set_pixel(self, x: int, y: int) -> None:
        """Set sub-pixel at (x, y) where y=0 is top and y=px_h-1 is bottom."""
        if 0 <= x < self.px_w and 0 <= y < self.px_h:
            self._grid[y // 4][x // 2] |= DOT_BITS[y % 4][x % 2]

    def draw_line(self, x0: int, y0: int, x1: int, y1: int) -> None:
        """Bresenham integer line between two sub-pixel coordinates."""
        dx = abs(x1 - x0)
        dy = -abs(y1 - y0)
        sx = 1 if x0 < x1 else -1
        sy = 1 if y0 < y1 else -1
        err = dx + dy
        while True:
            self.set_pixel(x0, y0)
            if x0 == x1 and y0 == y1:
                break
            e2 = 2 * err
            if e2 >= dy:
                err += dy
                x0 += sx
            if e2 <= dx:
                err += dx
                y0 += sy

    def fill_column(self, x: int, y_top: int) -> None:
        """Fill area under a curve from `y_top` down to the bottom of the canvas."""
        if not (0 <= x < self.px_w):
            return
        start = max(0, min(self.px_h - 1, y_top))
        for y in range(start, self.px_h):
            self.set_pixel(x, y)

    def draw_dashed_hline(self, y: int, *, step: int = 3) -> None:
        """Draw a subtle dashed horizontal threshold line at sub-pixel row `y`."""
        if not (0 <= y < self.px_h):
            return
        for x in range(0, self.px_w, max(2, step)):
            self.set_pixel(x, y)

    def render_lines(self) -> list[str]:
        return ["".join(chr(BRAILLE_BASE | mask) for mask in row) for row in self._grid]


def plot_latency_series(
    values: list[float | int],
    *,
    cols: int,
    rows: int,
    threshold: float | None = None,
    y_max: float | None = None,
    area_fill: bool = True,
) -> dict:
    """Plot a rolling latency series on a BrailleCanvas with Y-axis labels.

    Returns dict with:
      - `lines`: list[str] of Braille rows (len == rows)
      - `y_labels`: list[str] of aligned axis labels (top, mid, bottom)
      - `row_severities`: list[str] ('low' | 'mid' | 'high') per row for gradient coloring
      - `scale_max`: float max Y value
    """
    cols = max(4, cols)
    rows = max(2, rows)
    canvas = BrailleCanvas(cols, rows)

    clean = [max(0.0, float(v)) for v in values]
    peak = max(clean) if clean else 0.0
    scale_max = float(y_max) if y_max is not None else max(peak * 1.15, (threshold or 0.0) * 1.1, 100.0)

    def _to_y(val: float) -> int:
        ratio = max(0.0, min(1.0, val / scale_max)) if scale_max > 0 else 0.0
        return int(round((1.0 - ratio) * (canvas.px_h - 1)))

    if threshold is not None and 0.0 < threshold <= scale_max:
        canvas.draw_dashed_hline(_to_y(threshold), step=3)

    if clean:
        window = clean[-canvas.px_w :]
        n = len(window)
        pts: list[tuple[int, int]] = []
        for idx, val in enumerate(window):
            x = int(round((idx / max(1, n - 1)) * (canvas.px_w - 1))) if n > 1 else canvas.px_w - 1
            y = _to_y(val)
            pts.append((x, y))
        for i in range(len(pts)):
            x, y = pts[i]
            if area_fill:
                canvas.fill_column(x, y)
            else:
                canvas.set_pixel(x, y)
            if i > 0:
                px, py = pts[i - 1]
                canvas.draw_line(px, py, x, y)
                if area_fill and x > px + 1:
                    for mid_x in range(px + 1, x):
                        t = (mid_x - px) / (x - px)
                        canvas.fill_column(mid_x, int(round(py + t * (y - py))))

    # Gradient band per row: top third = high (coral), middle = mid (amber), bottom = low (emerald)
    row_severities: list[str] = []
    for r in range(rows):
        frac_from_bottom = 1.0 - (r / max(1, rows - 1))
        if frac_from_bottom >= 0.72:
            row_severities.append("high")
        elif frac_from_bottom >= 0.40:
            row_severities.append("mid")
        else:
            row_severities.append("low")

    y_labels = [""] * rows
    y_labels[0] = f"{int(scale_max):>4}ms"
    if rows >= 3:
        y_labels[rows // 2] = f"{int(scale_max / 2):>4}ms"
    y_labels[-1] = "   0ms"

    return {
        "lines": canvas.render_lines(),
        "y_labels": y_labels,
        "row_severities": row_severities,
        "scale_max": scale_max,
    }


def render_block_meter(value: float, maximum: float, width: int = 16) -> str:
    """Render a high-resolution segmented block meter using 1/8th blocks (▏..█)."""
    width = max(1, width)
    ratio = 0.0 if maximum <= 0 else max(0.0, min(1.0, float(value) / float(maximum)))
    total_eighths = int(round(ratio * width * 8))
    full = total_eighths // 8
    rem = total_eighths % 8
    parts = "█" * full
    if full < width:
        parts += BLOCK_EIGHTHS[rem] if rem > 0 else "░"
        parts += "░" * max(0, width - full - 1)
    return parts[:width]
