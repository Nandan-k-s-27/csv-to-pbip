"""Data quality checks and schema drift detection without exposing raw sensitive values."""

from __future__ import annotations

import re

import polars as pl
from pydantic import BaseModel, Field

_EMAIL_FMT_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_DATE_FMT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}.*)?$")
_PHONE_FMT_RE = re.compile(
    r"^(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}|[6-9]\d{4}[-.\s]?\d{5})$"
)
_NUMBER_FMT_RE = re.compile(r"^-?\d+(?:\.\d+)?$")


class SchemaDriftReport(BaseModel):
    """Comparison between a previous schema version and current dataset schema."""

    added_columns: list[str] = Field(default_factory=list)
    removed_columns: list[str] = Field(default_factory=list)
    changed_types: dict[str, tuple[str, str]] = Field(default_factory=dict)

    @property
    def has_drift(self) -> bool:
        return bool(self.added_columns or self.removed_columns or self.changed_types)


def detect_schema_drift(
    previous_schema: dict[str, str],
    current_schema: dict[str, str],
) -> SchemaDriftReport:
    """Detect added, removed, and type-changed columns compared with a baseline schema."""
    prev_keys = set(previous_schema)
    curr_keys = set(current_schema)
    changed = {
        col: (previous_schema[col], current_schema[col])
        for col in sorted(prev_keys & curr_keys)
        if previous_schema[col] != current_schema[col]
    }
    return SchemaDriftReport(
        added_columns=sorted(curr_keys - prev_keys),
        removed_columns=sorted(prev_keys - curr_keys),
        changed_types=changed,
    )


def count_invalid_format_values(col_name: str, series: pl.Series) -> int:
    """Count values failing expected semantic format checks (returns count only, never values)."""
    low = col_name.lower()
    values = [str(v).strip() for v in series.drop_nulls().cast(pl.Utf8).to_list() if str(v).strip()]
    if not values:
        return 0
    if "email" in low:
        return sum(1 for v in values if not _EMAIL_FMT_RE.match(v))
    if "phone" in low or "mobile" in low:
        return sum(1 for v in values if not _PHONE_FMT_RE.match(v))
    if low.endswith("_date") or low in ("date", "dob", "birth_date"):
        if series.dtype == pl.Date or isinstance(series.dtype, pl.Datetime):
            return 0
        return sum(1 for v in values if not _DATE_FMT_RE.match(v))
    if any(k in low for k in ("amount", "price", "revenue", "salary", "premium")):
        if series.dtype.is_numeric():
            return 0
        return sum(1 for v in values if not _NUMBER_FMT_RE.match(v.replace(",", "").lstrip("$")))
    return 0
