"""12-column grid to pixel coordinate compiler for 1280x720 Power BI pages."""

from __future__ import annotations

from dataclasses import dataclass

from csv_to_pbip.specs.report import GridPosition

PAGE_WIDTH = 1280
PAGE_HEIGHT = 720
MARGIN = 24
GUTTER = 16
GRID_COLS = 12
GRID_ROWS = 8


@dataclass(frozen=True)
class PixelBox:
    """Computed pixel coordinates for a visual container."""

    x: int
    y: int
    width: int
    height: int


def grid_to_pixels(grid: GridPosition) -> PixelBox:
    """Convert a 12-column, 8-row GridPosition to pixel coordinates on a 1280x720 canvas."""
    usable_w = PAGE_WIDTH - 2 * MARGIN - (GRID_COLS - 1) * GUTTER
    usable_h = PAGE_HEIGHT - 2 * MARGIN - (GRID_ROWS - 1) * GUTTER
    col_w = usable_w / GRID_COLS
    row_h = usable_h / GRID_ROWS

    x = round(MARGIN + grid.col * (col_w + GUTTER))
    y = round(MARGIN + grid.row * (row_h + GUTTER))
    width = round(grid.col_span * col_w + (grid.col_span - 1) * GUTTER)
    height = round(grid.row_span * row_h + (grid.row_span - 1) * GUTTER)
    return PixelBox(x=x, y=y, width=width, height=height)
