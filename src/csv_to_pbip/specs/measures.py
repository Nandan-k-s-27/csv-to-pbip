"""Pydantic models for pattern-based DAX measures (MeasureSetSpec)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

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


class MeasureSetSpec(BaseModel):
    """Collection of measures generated for the _Measures table."""

    measures: list[MeasureDefinitionSpec] = Field(default_factory=list)
