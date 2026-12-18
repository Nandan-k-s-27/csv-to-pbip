"""Deterministic dataset profiler producing ProfileSpec (profile.json)."""

from __future__ import annotations

import re
from datetime import datetime
from decimal import Decimal
from typing import Any

import polars as pl

from csv_to_pbip.ingest.pii import EMAIL_RE, PHONE_RE, detect_pii, mask_sample_rows
from csv_to_pbip.specs.profile import (
    ColumnProfile,
    InferredType,
    PatternFlag,
    ProfileSpec,
    QualityFlag,
    ValueCount,
)

DATE_FORMATS = (
    "%Y-%m-%d",
    "%m/%d/%Y",
    "%d/%m/%Y",
    "%Y/%m/%d",
)
DATETIME_FORMATS = (
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
)
CURRENCY_RE = re.compile(r"^\$?\s*-?[\d,]+(?:\.\d{1,4})?$")
INT_RE = re.compile(r"^-?\d+$")
DECIMAL_RE = re.compile(r"^-?\d+\.\d+$")
ZIP_RE = re.compile(r"^\d{5}(?:-\d{4})?$")
BOOL_VALUES = {"true", "false", "yes", "no", "y", "n", "0", "1"}


def _to_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float, Decimal)):
        return float(value)
    return None


def _detect_date_format(values: list[str]) -> tuple[InferredType | None, str | None]:
    """Detect if string values consistently match a date or datetime format."""
    if not values:
        return None, None
    sample = values[:100]
    for fmt in DATETIME_FORMATS:
        hits = 0
        for v in sample:
            try:
                datetime.strptime(v.strip(), fmt)
                hits += 1
            except ValueError:
                pass
        if hits / len(sample) >= 0.85:
            return "datetime", fmt
    for fmt in DATE_FORMATS:
        hits = 0
        for v in sample:
            try:
                datetime.strptime(v.strip(), fmt)
                hits += 1
            except ValueError:
                pass
        if hits / len(sample) >= 0.85:
            return "date", fmt
    return None, None


def infer_column_type(
    col_name: str,
    dtype: pl.DataType,
    str_samples: list[str],
    numeric_min: float | None = None,
    numeric_max: float | None = None,
) -> tuple[InferredType, str | None]:
    """Infer semantic column type from Polars dtype and sample values."""
    lower = col_name.lower()

    if dtype == pl.Boolean:
        return "bool", None
    if dtype == pl.Date:
        return "date", "%Y-%m-%d"
    if isinstance(dtype, pl.Datetime):
        return "datetime", "%Y-%m-%d %H:%M:%S"
    if dtype.is_integer():
        return "int", None
    if dtype.is_float() or isinstance(dtype, pl.Decimal):
        if ("lat" in lower or "latitude" in lower) and (
            numeric_min is not None
            and numeric_max is not None
            and -90.0 <= numeric_min <= numeric_max <= 90.0
        ):
            return "geo", None
        if ("lon" in lower or "lng" in lower or "longitude" in lower) and (
            numeric_min is not None
            and numeric_max is not None
            and -180.0 <= numeric_min <= numeric_max <= 180.0
        ):
            return "geo", None
        return "decimal", None

    # String / Utf8 fallback inspection
    non_empty = [v.strip() for v in str_samples if v and v.strip()]
    if not non_empty:
        return "text", None

    dt_type, dt_fmt = _detect_date_format(non_empty)
    if dt_type is not None:
        return dt_type, dt_fmt

    sample = non_empty[:100]
    if all(v.lower() in BOOL_VALUES for v in sample) and any(
        v.lower() in {"true", "false", "yes", "no"} for v in sample
    ):
        return "bool", None

    if all(INT_RE.match(v) for v in sample):
        # Preserve leading-zero zip codes or IDs as text if appropriate
        if any(len(v) > 1 and v.startswith("0") for v in sample):
            return "text", None
        return "int", None

    if all(INT_RE.match(v) or DECIMAL_RE.match(v) for v in sample):
        return "decimal", None

    if any(k in lower for k in ("borough", "city", "state", "country", "county", "zip", "postal")):
        return "geo", None

    return "text", None


def _detect_pattern_flags(
    col_name: str, inferred_type: InferredType, str_samples: list[str], is_pk: bool
) -> list[PatternFlag]:
    flags: list[PatternFlag] = []
    lower = col_name.lower()
    non_empty = [v.strip() for v in str_samples if v and v.strip()][:100]

    if is_pk or lower.endswith("_id") or lower == "id" or "unique_key" in lower:
        flags.append("id")
    if "lat" in lower and inferred_type == "geo":
        flags.append("lat")
    if ("lon" in lower or "lng" in lower) and inferred_type == "geo":
        flags.append("long")
    if ("zip" in lower or "postal" in lower) or (
        non_empty and sum(1 for v in non_empty if ZIP_RE.match(v)) / len(non_empty) >= 0.8
    ):
        flags.append("zip")
    if non_empty and sum(1 for v in non_empty if EMAIL_RE.match(v)) / len(non_empty) >= 0.5:
        flags.append("email")
    if non_empty and sum(1 for v in non_empty if PHONE_RE.match(v)) / len(non_empty) >= 0.5:
        flags.append("phone")
    if (
        non_empty
        and any("$" in v for v in non_empty)
        and sum(1 for v in non_empty if CURRENCY_RE.match(v)) / len(non_empty) >= 0.8
    ):
        flags.append("currency")
    return flags


def profile_dataframe(
    df: pl.DataFrame,
    dataset_name: str,
    source_path: str,
    include_sample_rows: bool = True,
    sample_size: int = 5,
    top_n: int = 10,
) -> ProfileSpec:
    """Profile a Polars DataFrame deterministically into a ProfileSpec."""
    row_count = df.height
    columns: list[ColumnProfile] = []
    pk_candidates: list[str] = []
    pii_columns: set[str] = set()

    for col_name in df.columns:
        series = df.get_column(col_name)
        null_count = int(series.null_count())
        null_pct = round((null_count / row_count) * 100.0, 2) if row_count > 0 else 0.0
        distinct_count = int(series.n_unique()) - (1 if null_count > 0 else 0)
        distinct_count = max(0, distinct_count)
        cardinality_ratio = round(distinct_count / row_count, 4) if row_count > 0 else 0.0

        non_null = series.drop_nulls()
        str_samples = [str(v) for v in non_null.head(200).to_list()]

        num_min: float | None = None
        num_max: float | None = None
        mean_val: float | None = None
        p25_val: float | None = None
        p50_val: float | None = None
        p75_val: float | None = None
        min_str: str | None = None
        max_str: str | None = None

        if non_null.len() > 0:
            if series.dtype.is_numeric():
                raw_min = non_null.min()
                raw_max = non_null.max()
                num_min = _to_float(raw_min)
                num_max = _to_float(raw_max)
                min_str = str(raw_min)
                max_str = str(raw_max)
                raw_mean = non_null.mean()
                mean_f = _to_float(raw_mean)
                mean_val = round(mean_f, 4) if mean_f is not None else None
                q25 = _to_float(non_null.quantile(0.25))
                q50 = _to_float(non_null.quantile(0.50))
                q75 = _to_float(non_null.quantile(0.75))
                p25_val = round(q25, 4) if q25 is not None else None
                p50_val = round(q50, 4) if q50 is not None else None
                p75_val = round(q75, 4) if q75 is not None else None
            elif series.dtype in (pl.Date,) or isinstance(series.dtype, pl.Datetime):
                min_str = str(non_null.min())
                max_str = str(non_null.max())

        inferred_type, date_format = infer_column_type(
            col_name, series.dtype, str_samples, num_min, num_max
        )
        is_pk = row_count > 0 and null_count == 0 and distinct_count == row_count
        if is_pk:
            pk_candidates.append(col_name)

        is_pii, pii_reason = detect_pii(col_name, str_samples)
        if is_pii:
            pii_columns.add(col_name)

        top_values: list[ValueCount] = []
        if non_null.len() > 0 and not is_pii:
            vc_df = (
                non_null.cast(pl.Utf8)
                .value_counts(sort=True)
                .head(top_n)
            )
            for row in vc_df.iter_rows():
                val_str = str(row[0])
                cnt = int(row[1])
                pct = round((cnt / row_count) * 100.0, 2) if row_count > 0 else 0.0
                top_values.append(ValueCount(value=val_str, count=cnt, pct=pct))

        pattern_flags = _detect_pattern_flags(col_name, inferred_type, str_samples, is_pk)
        quality_flags: list[QualityFlag] = []
        if null_pct >= 50.0:
            quality_flags.append("high_nulls")
        if row_count > 0 and distinct_count <= 1:
            quality_flags.append("constant")
        if is_pii:
            quality_flags.append("pii_risk")

        columns.append(
            ColumnProfile(
                name=col_name,
                original_name=col_name,
                inferred_type=inferred_type,
                polars_dtype=str(series.dtype),
                row_count=row_count,
                null_count=null_count,
                null_pct=null_pct,
                distinct_count=distinct_count,
                cardinality_ratio=cardinality_ratio,
                min_value=min_str,
                max_value=max_str,
                mean=mean_val,
                p25=p25_val,
                p50=p50_val,
                p75=p75_val,
                top_values=top_values,
                pattern_flags=pattern_flags,
                quality_flags=quality_flags,
                date_format=date_format,
                is_pk_candidate=is_pk,
                is_pii=is_pii,
                pii_reason=pii_reason,
            )
        )

    # Near-duplicate column detection on head sample
    near_dups: list[tuple[str, str]] = []
    if row_count > 0 and len(df.columns) > 1:
        head_df = df.head(500)
        cols = head_df.columns
        for i in range(len(cols)):
            s1_raw = head_df.get_column(cols[i])
            if s1_raw.null_count() == head_df.height:
                continue
            s1 = s1_raw.cast(pl.Utf8).fill_null("")
            for j in range(i + 1, len(cols)):
                s2_raw = head_df.get_column(cols[j])
                if s2_raw.null_count() == head_df.height:
                    continue
                s2 = s2_raw.cast(pl.Utf8).fill_null("")
                raw_eq = (s1 == s2).mean()
                eq_ratio = float(raw_eq) if isinstance(raw_eq, (int, float)) else 0.0
                if eq_ratio >= 0.98:
                    near_dups.append((cols[i], cols[j]))

    dup_names = {c for pair in near_dups for c in pair}
    for col in columns:
        if col.name in dup_names and "near_duplicate" not in col.quality_flags:
            col.quality_flags.append("near_duplicate")

    sample_rows: list[dict[str, Any]] = []
    if include_sample_rows and row_count > 0:
        raw_samples = [
            {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in row.items()}
            for row in df.head(sample_size).to_dicts()
        ]
        sample_rows = mask_sample_rows(raw_samples, pii_columns)

    return ProfileSpec(
        dataset_name=dataset_name,
        source_path=source_path,
        row_count=row_count,
        column_count=len(columns),
        columns=columns,
        pk_candidates=pk_candidates,
        near_duplicate_pairs=near_dups,
        sample_rows=sample_rows,
        sample_rows_included=include_sample_rows,
        pii_masked_columns=sorted(pii_columns),
    )
