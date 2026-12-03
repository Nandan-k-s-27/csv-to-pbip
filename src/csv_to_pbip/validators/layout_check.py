"""Layout validator for ReportSpec (no overlap, no off-canvas, max 8 visuals/page)."""

from __future__ import annotations

from pydantic import BaseModel, Field

from csv_to_pbip.compilers.layout import PAGE_HEIGHT, PAGE_WIDTH, grid_to_pixels
from csv_to_pbip.specs.report import ReportSpec


class LayoutCheckResult(BaseModel):
    """Result of checking ReportSpec grid and pixel layout constraints."""

    passed: bool
    errors: list[str] = Field(default_factory=list)


def validate_report_layout(report: ReportSpec, max_visuals_per_page: int = 8) -> LayoutCheckResult:
    """Validate page visual counts, canvas bounds, and non-overlapping boxes."""
    errors: list[str] = []

    for page in report.pages:
        if len(page.visuals) > max_visuals_per_page:
            errors.append(
                f"Page '{page.id}' has {len(page.visuals)} visuals (max {max_visuals_per_page})."
            )

        boxes: list[tuple[str, int, int, int, int]] = []
        for vis in page.visuals:
            b = grid_to_pixels(vis.grid)
            if b.x < 0 or b.y < 0 or b.x + b.width > PAGE_WIDTH or b.y + b.height > PAGE_HEIGHT:
                errors.append(
                    f"Page '{page.id}' visual '{vis.id}' is off-canvas: "
                    f"({b.x}, {b.y}, w={b.width}, h={b.height}) exceeds {PAGE_WIDTH}x{PAGE_HEIGHT}."
                )
            for other_id, ox, oy, ow, oh in boxes:
                overlap_x = b.x < ox + ow and ox < b.x + b.width
                overlap_y = b.y < oy + oh and oy < b.y + b.height
                if overlap_x and overlap_y:
                    errors.append(
                        f"Page '{page.id}' visuals '{vis.id}' and '{other_id}' overlap."
                    )
            boxes.append((vis.id, b.x, b.y, b.width, b.height))

    return LayoutCheckResult(passed=len(errors) == 0, errors=errors)
