"""Deterministic data cleaner producing cleaned Parquet and cleaning_log.json."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import polars as pl

from csv_to_pbip.specs.profile import ProfileSpec

_TRUE_LITERALS = ("true", "yes", "y", "1")
_FALSE_LITERALS = ("false", "no", "n", "0")


def normalize_column_name(name: str) -> str:
    """Normalize column names to clean snake_case identifiers."""
    cleaned = re.sub(r"[^\w\s]", "_", name.strip())
    cleaned = re.sub(r"\s+", "_", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_").lower()
    return cleaned or "column"


def clean_dataframe(df: pl.DataFrame, profile: ProfileSpec) -> tuple[pl.DataFrame, dict[str, Any]]:
    """Trim whitespace, normalize column names, parse detected dates, and log actions."""
    log: dict[str, Any] = {
        "original_rows": df.height,
        "original_columns": df.width,
        "renamed_columns": {},
        "trimmed_columns": [],
        "parsed_date_columns": [],
        "dropped_all_null_columns": [],
    }

    # Build unique normalized column names (collision-safe for inputs like ['foo', 'foo_1', 'foo'])
    seen: dict[str, int] = {}
    used: set[str] = set()
    rename_map: dict[str, str] = {}
    for col in df.columns:
        base = normalize_column_name(col)
        if base in used:
            counter = seen.get(base, 0) + 1
            target = f"{base}_{counter}"
            while target in used:
                counter += 1
                target = f"{base}_{counter}"
            seen[base] = counter
        else:
            seen.setdefault(base, 0)
            target = base
        used.add(target)
        rename_map[col] = target
        if target != col:
            log["renamed_columns"][col] = target

    cleaned = df.rename(rename_map)

    # Drop 100%-null columns
    all_null_cols = [
        c
        for c in cleaned.columns
        if cleaned.get_column(c).null_count() == cleaned.height and cleaned.height > 0
    ]
    if all_null_cols:
        cleaned = cleaned.drop(all_null_cols)
        log["dropped_all_null_columns"] = all_null_cols

    # Trim whitespace on string columns and parse dates where profiled
    prof_by_orig = {c.original_name: c for c in profile.columns}
    exprs: list[pl.Expr] = []
    for orig_name, new_name in rename_map.items():
        if new_name in all_null_cols:
            continue
        series = cleaned.get_column(new_name)
        col_prof = prof_by_orig.get(orig_name)
        if series.dtype == pl.Utf8:
            trimmed = pl.col(new_name).str.strip_chars()
            log["trimmed_columns"].append(new_name)
            if (
                col_prof is not None
                and col_prof.inferred_type in ("date", "datetime")
                and col_prof.date_format is not None
            ):
                if col_prof.inferred_type == "date":
                    exprs.append(
                        trimmed.str.to_date(col_prof.date_format, strict=False).alias(new_name)
                    )
                else:
                    polars_fmt = col_prof.date_format.replace(".%f", "%.f")
                    exprs.append(trimmed.str.to_datetime(polars_fmt, strict=False).alias(new_name))
                log["parsed_date_columns"].append(new_name)
            elif col_prof is not None and col_prof.inferred_type == "bool":
                low = trimmed.str.to_lowercase()
                exprs.append(
                    pl.when(low.is_in(_TRUE_LITERALS))
                    .then(pl.lit(True))
                    .when(low.is_in(_FALSE_LITERALS))
                    .then(pl.lit(False))
                    .otherwise(pl.lit(None, dtype=pl.Boolean))
                    .alias(new_name)
                )
            else:
                exprs.append(trimmed.alias(new_name))
        else:
            exprs.append(pl.col(new_name))

    if exprs:
        cleaned = cleaned.select(exprs)

    log["cleaned_rows"] = cleaned.height
    log["cleaned_columns"] = cleaned.width
    return cleaned, log


def write_cleaned_outputs(
    df: pl.DataFrame,
    cleaning_log: dict[str, Any],
    parquet_path: Path,
    log_path: Path,
) -> None:
    """Write cleaned Parquet file and cleaning_log.json."""
    parquet_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    df.write_parquet(parquet_path)
    log_path.write_text(json.dumps(cleaning_log, indent=2), encoding="utf-8")
