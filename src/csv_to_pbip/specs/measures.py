"""Pydantic models for pattern-based DAX measures (MeasureSetSpec)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

PatternName = Literal[
    "sum",
    "average",
    "min",
    "max",
    "row_count",
    "distinct_count",
    "mtd",
    "qtd",
    "ytd",
    "prior_year",
    "yoy_pct",
    "rolling_12m",
    "ratio",
    "pct_of_total",
    "rank_top_n",
    "avg_duration_hours",
    "sla_pct",
    "custom_dax",
]


PATTERN_REQUIRED_FIELDS: dict[PatternName, tuple[str, ...]] = {
    "sum": ("base_table", "column"),
    "average": ("base_table", "column"),
    "min": ("base_table", "column"),
    "max": ("base_table", "column"),
    "row_count": ("base_table",),
    "distinct_count": ("base_table", "column"),
    "mtd": ("numerator_measure",),
    "qtd": ("numerator_measure",),
    "ytd": ("numerator_measure",),
    "prior_year": ("numerator_measure",),
    "yoy_pct": ("numerator_measure",),
    "rolling_12m": ("numerator_measure",),
    "ratio": ("numerator_measure", "denominator_measure"),
    "pct_of_total": ("numerator_measure", "category_table", "dimension_column"),
    "rank_top_n": ("numerator_measure", "category_table", "dimension_column"),
    "avg_duration_hours": ("base_table", "start_date_column", "end_date_column"),
    "sla_pct": ("base_table", "start_date_column", "end_date_column"),
    "custom_dax": ("custom_expression",),
}


class MeasureDefinitionSpec(BaseModel):
    """Specification for a single DAX measure compiled from a tested pattern."""

    name: str
    pattern: PatternName
    table: str = "_Measures"
    base_table: str | None = None
    column: str | None = None
    numerator_measure: str | None = None
    denominator_measure: str | None = None
    date_column: str | None = None
    start_date_column: str | None = None
    end_date_column: str | None = None
    sla_hours: float | None = None
    dimension_column: str | None = None
    category_table: str | None = None
    custom_expression: str | None = None
    format_string: str = "#,0"
    display_folder: str = "General"
    description: str = ""

    @model_validator(mode="after")
    def _validate_pattern_fields(self) -> MeasureDefinitionSpec:
        required = PATTERN_REQUIRED_FIELDS.get(self.pattern, ())
        missing = [field for field in required if not getattr(self, field)]
        if missing:
            raise ValueError(
                f"Measure '{self.name}' with pattern '{self.pattern}' requires: {', '.join(missing)}."
            )
        return self


class MeasureSetSpec(BaseModel):
    """Collection of measures generated for the _Measures table."""

    measures: list[MeasureDefinitionSpec] = Field(default_factory=list)
