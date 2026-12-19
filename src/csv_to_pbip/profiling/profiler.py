"""Safe streaming dataset profiling report (never exposes raw sensitive values)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Literal

import polars as pl
from pydantic import BaseModel, Field

from csv_to_pbip.profiling.data_quality import (
    SchemaDriftReport,
    count_invalid_format_values,
    detect_schema_drift,
)

ScanStatus = Literal["FULLY_SCANNED", "NOT_FULLY_SCANNED"]


class ColumnProfileReport(BaseModel):
    """Non-sensitive statistical summary for one dataset column."""

    name: str
    dtype: str
    row_count: int
    null_count: int
    null_pct: float
    distinct_count: int
    unique_count: int
    cardinality_ratio: float
    invalid_format_count: int = 0
    is_high_cardinality: bool = False
    is_potential_identifier: bool = False
    length_bucket_counts: dict[str, int] = Field(default_factory=dict)
    numeric_sign_counts: dict[str, int] = Field(default_factory=dict)


class DatasetProfileReport(BaseModel):
    """Complete governance-safe dataset profiling report (zero raw cell values)."""

    dataset_id: str
    file_format: str
    row_count: int
    column_count: int
    duplicate_row_count: int
    scan_status: ScanStatus
    malformed_rows: int = 0
    formula_cells_detected: int = 0
    script_cells_detected: int = 0
    columns: list[ColumnProfileReport] = Field(default_factory=list)
    schema_drift: SchemaDriftReport | None = None
    potential_sensitive_columns: list[str] = Field(default_factory=list)


_SENSITIVE_NAME_HINTS = (
    "email",
    "phone",
    "mobile",
    "aadhaar",
    "aadhar",
    "pan",
    "passport",
    "ssn",
    "tax",
    "salary",
    "bank",
    "account",
    "card",
    "cvv",
    "password",
    "secret",
    "token",
    "api_key",
    "address",
    "dob",
    "birth",
    "name",
    "ip",
)


def _length_bucket(length: int) -> str:
    if length <= 4:
        return "1-4"
    if length <= 12:
        return "5-12"
    if length <= 32:
        return "13-32"
    return "33+"


def profile_batches(
    batches: Iterable[pl.DataFrame],
    *,
    dataset_id: str,
    file_format: str,
    scan_complete: bool = True,
    malformed_rows: int = 0,
    formula_cells_detected: int = 0,
    script_cells_detected: int = 0,
    previous_schema: dict[str, str] | None = None,
    max_distinct_track: int = 50_000,
) -> DatasetProfileReport:
    """Profile streaming Polars batches without storing or exposing raw sensitive values."""
    total_rows = 0
    dup_rows = 0
    seen_row_hashes: set[str] = set()
    col_names: list[str] = []
    col_dtypes: dict[str, str] = {}
    null_counts: dict[str, int] = {}
    invalid_counts: dict[str, int] = {}
    distinct_hashes: dict[str, set[str]] = {}
    distinct_overflow: dict[str, bool] = {}
    len_buckets: dict[str, dict[str, int]] = {}
    sign_counts: dict[str, dict[str, int]] = {}

    for df in batches:
        if not col_names:
            col_names = list(df.columns)
            for col in col_names:
                col_dtypes[col] = str(df.schema[col])
                null_counts[col] = 0
                invalid_counts[col] = 0
                distinct_hashes[col] = set()
                distinct_overflow[col] = False
                len_buckets[col] = {}
                sign_counts[col] = {}

        total_rows += df.height
        # Track duplicate rows via SHA-256 digests (bounded to keep memory safe)
        if len(seen_row_hashes) < max_distinct_track:
            for row in df.iter_rows():
                rh = hashlib.sha256(repr(row).encode("utf-8", errors="replace")).hexdigest()[:16]
                if rh in seen_row_hashes:
                    dup_rows += 1
                elif len(seen_row_hashes) < max_distinct_track:
                    seen_row_hashes.add(rh)

        for col in col_names:
            series = df.get_column(col)
            null_counts[col] += int(series.null_count())
            invalid_counts[col] += count_invalid_format_values(col, series)

            non_null = series.drop_nulls()
            if not distinct_overflow[col]:
                seen_col = distinct_hashes[col]
                for raw in non_null.cast(pl.Utf8).to_list():
                    vh = hashlib.sha256(str(raw).encode("utf-8", errors="replace")).hexdigest()[:16]
                    seen_col.add(vh)
                    if len(seen_col) >= max_distinct_track:
                        distinct_overflow[col] = True
                        break

            for raw in non_null.cast(pl.Utf8).to_list():
                b = _length_bucket(len(str(raw)))
                len_buckets[col][b] = len_buckets[col].get(b, 0) + 1

            if series.dtype.is_numeric() and non_null.len() > 0:
                neg = int((non_null < 0).sum())
                zero = int((non_null == 0).sum())
                pos = int((non_null > 0).sum())
                sign_counts[col]["negative"] = sign_counts[col].get("negative", 0) + neg
                sign_counts[col]["zero"] = sign_counts[col].get("zero", 0) + zero
                sign_counts[col]["positive"] = sign_counts[col].get("positive", 0) + pos

    col_reports: list[ColumnProfileReport] = []
    potential_sensitive: list[str] = []
    for col in col_names:
        nulls = null_counts[col]
        null_pct = round((nulls / total_rows) * 100.0, 2) if total_rows > 0 else 0.0
        distinct = len(distinct_hashes[col])
        ratio = round(distinct / total_rows, 4) if total_rows > 0 else 0.0
        low = col.lower()
        is_high_card = total_rows > 10 and ratio >= 0.8
        is_potential_id = (
            low == "id"
            or low.endswith(("_id", "_key", "_number", "_no", "_code"))
            or (total_rows > 1 and nulls == 0 and ratio >= 0.99)
        )
        if any(h in low for h in _SENSITIVE_NAME_HINTS):
            potential_sensitive.append(col)
        col_reports.append(
            ColumnProfileReport(
                name=col,
                dtype=col_dtypes[col],
                row_count=total_rows,
                null_count=nulls,
                null_pct=null_pct,
                distinct_count=distinct,
                unique_count=distinct,
                cardinality_ratio=ratio,
                invalid_format_count=invalid_counts[col],
                is_high_cardinality=is_high_card,
                is_potential_identifier=is_potential_id,
                length_bucket_counts=len_buckets[col],
                numeric_sign_counts=sign_counts[col],
            )
        )

    drift = detect_schema_drift(previous_schema, col_dtypes) if previous_schema is not None else None
    return DatasetProfileReport(
        dataset_id=dataset_id,
        file_format=file_format,
        row_count=total_rows,
        column_count=len(col_names),
        duplicate_row_count=dup_rows,
        scan_status="FULLY_SCANNED" if scan_complete else "NOT_FULLY_SCANNED",
        malformed_rows=malformed_rows,
        formula_cells_detected=formula_cells_detected,
        script_cells_detected=script_cells_detected,
        columns=col_reports,
        schema_drift=drift,
        potential_sensitive_columns=sorted(potential_sensitive),
    )
