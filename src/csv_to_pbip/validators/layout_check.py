"""Layout validator for ReportSpec (no overlap, no off-canvas, max 8 visuals/page)."""

from __future__ import annotations

from pydantic import BaseModel, Field

from csv_to_pbip.compilers.layout import PAGE_HEIGHT, PAGE_WIDTH, grid_to_pixels
from csv_to_pbip.specs.measures import MeasureSetSpec
from csv_to_pbip.specs.model import ModelSpec
from csv_to_pbip.specs.report import ReportSpec


class LayoutCheckResult(BaseModel):
    """Result of checking ReportSpec grid and pixel layout constraints."""

    passed: bool
    errors: list[str] = Field(default_factory=list)


def validate_report_layout(report: ReportSpec, max_visuals_per_page: int = 8) -> LayoutCheckResult:
    """Validate page IDs, visual counts, canvas bounds, and non-overlapping boxes."""
    errors: list[str] = []
    if not report.pages:
        errors.append("Report must contain at least one page.")

    seen_page_ids: set[str] = set()
    for page in report.pages:
        if not page.id or any(ch in page.id for ch in ("/", "\\")):
            errors.append(f"Invalid page id '{page.id}'.")
        if page.id in seen_page_ids:
            errors.append(f"Duplicate page id '{page.id}'.")
        seen_page_ids.add(page.id)

        if len(page.visuals) > max_visuals_per_page:
            errors.append(
                f"Page '{page.id}' has {len(page.visuals)} visuals (max {max_visuals_per_page})."
            )

        seen_visual_ids: set[str] = set()
        boxes: list[tuple[str, int, int, int, int]] = []
        for vis in page.visuals:
            if not vis.id or any(ch in vis.id for ch in ("/", "\\")):
                errors.append(f"Page '{page.id}' has invalid visual id '{vis.id}'.")
            if vis.id in seen_visual_ids:
                errors.append(f"Page '{page.id}' has duplicate visual id '{vis.id}'.")
            seen_visual_ids.add(vis.id)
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


def validate_report_bindings(
    report: ReportSpec,
    model: ModelSpec,
    measure_set: MeasureSetSpec,
) -> LayoutCheckResult:
    """Validate that every visual FieldBinding references an existing column or measure."""
    valid_columns: dict[str, set[str]] = {
        table.name: {col.name for col in table.columns} for table in model.tables
    }
    valid_measures: dict[str, set[str]] = {}
    for measure in measure_set.measures:
        valid_measures.setdefault(measure.table, set()).add(measure.name)

    errors: list[str] = []
    for page in report.pages:
        for vis in page.visuals:
            for binding in vis.bindings:
                if binding.is_measure:
                    table_measures = valid_measures.get(binding.entity, set())
                    if binding.property not in table_measures:
                        errors.append(
                            f"Page '{page.id}' visual '{vis.id}' references missing measure "
                            f"'{binding.entity}[{binding.property}]'. "
                            f"Valid measures in '{binding.entity}': {sorted(table_measures)}"
                        )
                else:
                    table_cols = valid_columns.get(binding.entity, set())
                    if binding.property not in table_cols:
                        errors.append(
                            f"Page '{page.id}' visual '{vis.id}' references missing column "
                            f"'{binding.entity}[{binding.property}]'. "
                            f"Valid columns in '{binding.entity}': {sorted(table_cols)}"
                        )

    return LayoutCheckResult(passed=len(errors) == 0, errors=errors)
