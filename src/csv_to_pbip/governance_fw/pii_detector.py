"""Structured column-level PII detector combining PresidioEngine with statistical signals."""

from __future__ import annotations

import polars as pl
from pydantic import BaseModel, Field

from csv_to_pbip.governance_fw.presidio_engine import PresidioEngine


class ColumnPiiReport(BaseModel):
    """Non-sensitive column PII inspection summary (counts & types only, never raw values)."""

    column_name: str
    is_pii: bool
    entity_counts: dict[str, int] = Field(default_factory=dict)
    max_score: float = 0.0
    sample_values_scanned: int = 0
    hit_ratio: float = 0.0
    engine_used: str = "deterministic_builtin"


def detect_column_pii(
    series: pl.Series,
    column_name: str,
    *,
    engine: PresidioEngine | None = None,
    max_samples: int = 500,
) -> ColumnPiiReport:
    """Inspect textual values inside a single structured column (not whole-file concatenation)."""
    analyzer = engine or PresidioEngine()
    non_null = series.drop_nulls().cast(pl.Utf8)
    samples = [str(v).strip() for v in non_null.head(max_samples).to_list() if str(v).strip()]
    if not samples:
        return ColumnPiiReport(
            column_name=column_name,
            is_pii=False,
            engine_used=analyzer.engine_name,
        )

    entity_counts: dict[str, int] = {}
    rows_with_hit = 0
    max_score = 0.0

    for val in samples:
        dets = analyzer.analyze(val, column_context=column_name)
        if dets:
            rows_with_hit += 1
            seen_types = {d.entity_type for d in dets}
            for et in seen_types:
                entity_counts[et] = entity_counts.get(et, 0) + 1
            max_score = max(max_score, max(d.score for d in dets))

    hit_ratio = rows_with_hit / len(samples)
    # Any secret/card/gov-id match or >=10% email/phone/PII triggers column PII flag
    high_risk_types = {"API_KEY_OR_SECRET", "CREDIT_CARD", "US_SSN", "INDIA_PAN", "INDIA_AADHAAR"}
    is_pii = bool(
        any(et in high_risk_types for et in entity_counts)
        or hit_ratio >= 0.10
    )
    return ColumnPiiReport(
        column_name=column_name,
        is_pii=is_pii,
        entity_counts=dict(sorted(entity_counts.items())),
        max_score=round(max_score, 3),
        sample_values_scanned=len(samples),
        hit_ratio=round(hit_ratio, 4),
        engine_used=analyzer.engine_name,
    )
