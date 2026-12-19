"""Pydantic models for pattern-based DAX measures (MeasureSetSpec)."""

from __future__ import annotations

import math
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
    base_table: str | None = Field(
        default=None,
        description="Fact table name for aggregations (sum, average, min, max, row_count, distinct_count, avg_duration_hours, sla_pct).",
    )
    column: str | None = Field(
        default=None, description="Fact column name for sum, average, min, max, distinct_count."
    )
    numerator_measure: str | None = Field(
        default=None,
        description="Existing measure name for time intelligence, ratio, pct_of_total, rank_top_n.",
    )
    denominator_measure: str | None = Field(
        default=None, description="Existing denominator measure name for ratio."
    )
    date_column: str | None = Field(
        default=None, description="Date column in Dim Date (defaults to 'Date')."
    )
    start_date_column: str | None = Field(
        default=None, description="Start datetime column for avg_duration_hours and sla_pct."
    )
    end_date_column: str | None = Field(
        default=None, description="End datetime column for avg_duration_hours and sla_pct."
    )
    sla_hours: float | None = Field(
        default=None, description="SLA threshold in hours for sla_pct (defaults to 48.0)."
    )
    dimension_column: str | None = Field(
        default=None,
        description="Required column name in category_table for pct_of_total and rank_top_n (e.g. 'Region').",
    )
    category_table: str | None = Field(
        default=None,
        description="Required dimension table name for pct_of_total and rank_top_n (e.g. 'Dim Geography').",
    )
    custom_expression: str | None = None
    format_string: str = "#,0"
    display_folder: str = "General"
    description: str = ""

    @model_validator(mode="after")
    def _validate_pattern_fields(self) -> MeasureDefinitionSpec:
        if (
            self.pattern in ("pct_of_total", "rank_top_n")
            and not self.dimension_column
            and self.column
        ):
            self.dimension_column = self.column
        required = PATTERN_REQUIRED_FIELDS.get(self.pattern, ())
        missing = [field for field in required if not getattr(self, field)]
        if missing:
            raise ValueError(
                f"Measure '{self.name}' with pattern '{self.pattern}' requires: {', '.join(missing)}."
            )
        if self.sla_hours is not None and (
            not math.isfinite(self.sla_hours) or self.sla_hours <= 0
        ):
            raise ValueError(f"Measure '{self.name}': sla_hours must be a positive finite number.")
        if self.sla_hours is not None and (
            not math.isfinite(self.sla_hours) or self.sla_hours <= 0
        ):
            raise ValueError(f"Measure '{self.name}': sla_hours must be a positive finite number.")
        return self


class MeasureSetSpec(BaseModel):
    """Collection of measures generated for the _Measures table."""

    measures: list[MeasureDefinitionSpec] = Field(default_factory=list)
