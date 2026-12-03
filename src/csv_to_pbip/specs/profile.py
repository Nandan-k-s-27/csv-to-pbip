"""Pydantic models for dataset profiling (profile.json)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

InferredType = Literal["int", "decimal", "date", "datetime", "bool", "text", "geo"]
PatternFlag = Literal[
    "id",
    "email",
    "phone",
    "currency",
    "lat",
    "long",
    "zip",
    "name_candidate",
    "address_candidate",
]
QualityFlag = Literal["high_nulls", "constant", "near_duplicate", "mixed_types", "pii_risk"]


class ValueCount(BaseModel):
    """Top-N value frequency entry."""

    value: str
    count: int
    pct: float


class ColumnProfile(BaseModel):
    """Deterministic statistical and semantic profile of a single column."""

    name: str
    original_name: str
    inferred_type: InferredType
    polars_dtype: str
    row_count: int
    null_count: int
    null_pct: float
    distinct_count: int
    cardinality_ratio: float
    min_value: str | None = None
    max_value: str | None = None
    mean: float | None = None
    p25: float | None = None
    p50: float | None = None
    p75: float | None = None
    top_values: list[ValueCount] = Field(default_factory=list)
    pattern_flags: list[PatternFlag] = Field(default_factory=list)
    quality_flags: list[QualityFlag] = Field(default_factory=list)
    date_format: str | None = None
    is_pk_candidate: bool = False
    is_pii: bool = False
    pii_reason: str | None = None


class ProfileSpec(BaseModel):
    """Complete dataset profile passed to downstream LLM agents (never raw full data)."""

    dataset_name: str
    source_path: str
    row_count: int
    column_count: int
    columns: list[ColumnProfile]
    pk_candidates: list[str] = Field(default_factory=list)
    near_duplicate_pairs: list[tuple[str, str]] = Field(default_factory=list)
    sample_rows: list[dict[str, Any]] = Field(default_factory=list)
    sample_rows_included: bool = True
    pii_masked_columns: list[str] = Field(default_factory=list)
