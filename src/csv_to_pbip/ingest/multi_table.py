"""Multi-table directory ingestion, star-schema classification, and relationship discovery."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import polars as pl

from csv_to_pbip.ingest.cleaner import clean_dataframe
from csv_to_pbip.ingest.loaders import load_dataset
from csv_to_pbip.ingest.profiler import profile_dataframe
from csv_to_pbip.specs.model import (
    ColumnSpec,
    HierarchyLevelSpec,
    HierarchySpec,
    ModelSpec,
    RelationshipSpec,
    SummarizeBy,
    TableSpec,
)
from csv_to_pbip.specs.model_helpers import (
    build_dim_date_table as _build_dim_date_table,
)
from csv_to_pbip.specs.model_helpers import (
    infer_data_category as _infer_data_category,
)
from csv_to_pbip.specs.model_helpers import (
    to_tmdl_type as _to_tmdl_type,
)
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec

SUPPORTED_TABLE_SUFFIXES = frozenset({".csv", ".tsv", ".parquet"})
_DATE_TABLE_NAMES = frozenset({"dim_date", "dimdate", "date", "calendar", "dim_calendar"})
_ACRONYMS = frozenset(
    {
        "id",
        "rm",
        "bm",
        "bom",
        "rd",
        "dq",
        "pr",
        "sku",
        "url",
        "kpi",
        "sla",
        "fy",
        "ytd",
        "mtd",
        "qtd",
        "yoy",
        "hr",
        "it",
        "us",
        "uk",
        "api",
    }
)
_NON_ADDITIVE_TOKENS = (
    "ratio",
    "pct",
    "percent",
    "rate",
    "margin",
    "index",
    "score",
    "days_",
    "_days",
)
_CANONICAL_DATE_MAP: dict[
    str, tuple[str, str | None, str | None, SummarizeBy, bool, str | None]
] = {
    "date": ("Date", "yyyy-MM-dd", "Time", "none", False, None),
    "year": ("Year", "0", None, "none", False, None),
    "quarter": ("Quarter", None, None, "none", False, None),
    "month_number": ("MonthNumber", None, None, "none", True, None),
    "month_name": ("MonthName", None, None, "none", False, "MonthNumber"),
    "year_month": ("YearMonth", None, None, "none", False, None),
}

DiscoveredKind = Literal["fact", "dimension", "date"]


@dataclass
class DiscoveredTable:
    """Loaded, cleaned, and profiled table discovered inside a dataset directory."""

    path: Path
    source_file: str
    table_name: str
    table_kind: DiscoveredKind
    cleaned_df: pl.DataFrame
    cleaning_log: dict[str, Any]
    profile: ProfileSpec
    date_col: str | None = None
    date_id_col: str | None = None
    pk_col: str | None = None
    fk_cols: set[str] = field(default_factory=set)


@dataclass
class MultiTableBundle:
    """Result of loading a directory of CSV/TSV/Parquet tables into a star-schema ModelSpec."""

    tables: list[DiscoveredTable]
    primary_fact: DiscoveredTable
    model_spec: ModelSpec
    cleaning_logs: dict[str, dict[str, Any]]
    relationship_diagnostics: list[dict[str, Any]]


def discover_table_files(directory: Path) -> list[Path]:
    """Return sorted CSV, TSV, and Parquet files directly inside directory."""
    if not directory.is_dir():
        raise NotADirectoryError(f"Expected a directory of datasets: {directory}")
    files = sorted(
        (
            p
            for p in directory.iterdir()
            if p.is_file()
            and not p.name.startswith(".")
            and p.suffix.lower() in SUPPORTED_TABLE_SUFFIXES
        ),
        key=lambda p: p.name.lower(),
    )
    if not files:
        raise ValueError(f"No supported dataset files (.csv, .tsv, .parquet) found in {directory}")
    return files


def _split_identifier(raw: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw)
    return [tok for tok in re.split(r"[\s_\-]+", spaced) if tok]


def format_table_name(stem: str) -> str:
    """Format a filename stem into a readable Power BI table name."""
    tokens = _split_identifier(stem)
    parts = [tok.upper() if tok.lower() in _ACRONYMS else tok.capitalize() for tok in tokens]
    return " ".join(parts) or "Table"


def format_column_display_name(col: str) -> str:
    """Format a normalized snake_case column name into a readable Power BI display name."""
    tokens = _split_identifier(col)
    parts = [tok.upper() if tok.lower() in _ACRONYMS else tok.capitalize() for tok in tokens]
    return " ".join(parts) or col


def _classify_stem(stem: str) -> DiscoveredKind | None:
    low = stem.lower()
    if low in _DATE_TABLE_NAMES:
        return "date"
    if low.startswith(("fact_", "fct_")) or (low.startswith("fact") and len(low) > 4):
        return "fact"
    if low.startswith("dim_") or (low.startswith("dim") and len(low) > 3):
        return "dimension"
    return None


def _is_valid_pk_profile(cp: ColumnProfile) -> bool:
    return cp.is_pk_candidate and cp.inferred_type in ("int", "text")


def _pick_pk_column(table: DiscoveredTable) -> str | None:
    candidates = [c for c in table.profile.columns if _is_valid_pk_profile(c)]
    if not candidates:
        return None
    preferred = [
        c
        for c in candidates
        if c.name == "id" or c.name.endswith(("_id", "_key", "_number", "_code"))
    ]
    if preferred:
        # Prefer exact id / _id / _key surrogate keys first
        exact_id = [c for c in preferred if c.name == "id" or c.name.endswith(("_id", "_key"))]
        return (exact_id[0] if exact_id else preferred[0]).name
    return candidates[0].name


def _is_yyyymmdd_series(df: pl.DataFrame, id_col: str, date_col: str) -> bool:
    """Return True if integer id_col matches YYYYMMDD values of date_col."""
    if not df.schema[id_col].is_integer() or df.height == 0:
        return False
    expected = df.select(
        pl.col(date_col).dt.strftime("%Y%m%d").cast(pl.Int64).alias("exp"),
        pl.col(id_col).cast(pl.Int64).alias("act"),
    )
    matches = expected.select((pl.col("exp") == pl.col("act")).all()).item()
    return bool(matches)


def _normalize_date_table(df: pl.DataFrame) -> tuple[pl.DataFrame, str | None, str | None]:
    """Normalize a date dimension DataFrame to canonical Dim Date columns.

    Returns (normalized_df, date_col, surrogate_id_col). If no unique non-null date
    column exists, returns (df, None, None).
    """
    date_candidates: list[str] = [
        c for c in ("date", "full_date", "calendar_date") if c in df.columns
    ]
    if not date_candidates:
        date_candidates = [
            c
            for c in df.columns
            if df.schema[c] == pl.Date or isinstance(df.schema[c], pl.Datetime)
        ]
    if not date_candidates:
        return df, None, None

    src_date_col = date_candidates[0]
    dtype = df.schema[src_date_col]
    if isinstance(dtype, pl.Datetime):
        work = df.with_columns(pl.col(src_date_col).dt.date().alias("date"))
    elif dtype == pl.Date:
        work = df.with_columns(pl.col(src_date_col).alias("date"))
    else:
        work = df.with_columns(
            pl.col(src_date_col).cast(pl.Utf8).str.to_date("%Y-%m-%d", strict=False).alias("date")
        )
    if src_date_col != "date":
        work = work.drop(src_date_col)

    date_s = work.get_column("date")
    if work.height == 0 or date_s.null_count() > 0 or date_s.n_unique() != work.height:
        return df, None, None

    if "year" in work.columns:
        work = work.with_columns(pl.col("year").cast(pl.Int64).alias("year"))
    else:
        work = work.with_columns(pl.col("date").dt.year().cast(pl.Int64).alias("year"))

    month_src = next((c for c in ("month_number", "month_num", "month") if c in work.columns), None)
    if month_src is not None:
        work = work.with_columns(pl.col(month_src).cast(pl.Int64).alias("month_number"))
        if month_src != "month_number":
            work = work.drop(month_src)
    else:
        work = work.with_columns(pl.col("date").dt.month().cast(pl.Int64).alias("month_number"))

    month_name_src = next((c for c in ("month_name", "monthname") if c in work.columns), None)
    if month_name_src is not None:
        work = work.with_columns(pl.col(month_name_src).cast(pl.Utf8).alias("month_name"))
        if month_name_src != "month_name":
            work = work.drop(month_name_src)
    else:
        work = work.with_columns(pl.col("date").dt.strftime("%B").alias("month_name"))

    if "quarter" in work.columns:
        if work.schema["quarter"].is_integer():
            work = work.with_columns(
                (pl.lit("Q") + pl.col("quarter").cast(pl.Utf8)).alias("quarter")
            )
        else:
            work = work.with_columns(pl.col("quarter").cast(pl.Utf8).alias("quarter"))
    else:
        work = work.with_columns(
            (pl.lit("Q") + pl.col("date").dt.quarter().cast(pl.Utf8)).alias("quarter")
        )

    ym_src = next((c for c in ("year_month", "yearmonth") if c in work.columns), None)
    if ym_src is not None:
        work = work.with_columns(pl.col(ym_src).cast(pl.Utf8).alias("year_month"))
        if ym_src != "year_month":
            work = work.drop(ym_src)
    else:
        work = work.with_columns(pl.col("date").dt.strftime("%Y-%m").alias("year_month"))

    canonical_order = ["date", "year", "quarter", "month_number", "month_name", "year_month"]
    extra_cols = [c for c in work.columns if c not in canonical_order]
    work = work.select([*canonical_order, *extra_cols])

    surrogate_id_col: str | None = None
    for col in extra_cols:
        if (
            col in ("date_id", "date_key")
            and work.get_column(col).null_count() == 0
            and work.get_column(col).n_unique() == work.height
            and _is_yyyymmdd_series(work, col, "date")
        ):
            surrogate_id_col = col
            break

    return work, "date", surrogate_id_col


def _dtypes_compatible(left: pl.DataType, right: pl.DataType) -> bool:
    if left.is_integer() and right.is_integer():
        return True
    if left == pl.Utf8 and right == pl.Utf8:
        return True
    return bool(left == pl.Date and right == pl.Date)


def _overlap_stats(
    fact_df: pl.DataFrame, fact_col: str, dim_df: pl.DataFrame, dim_col: str
) -> tuple[int, int, int, float]:
    f_vals = set(fact_df.get_column(fact_col).drop_nulls().to_list())
    d_vals = set(dim_df.get_column(dim_col).drop_nulls().to_list())
    if not f_vals:
        return 0, 0, 0, 0.0
    overlap = len(f_vals & d_vals)
    orphans = len(f_vals - d_vals)
    return overlap, len(f_vals), orphans, overlap / len(f_vals)


def _derive_date_col_name(fk_col: str, existing: set[str]) -> str:
    if fk_col.endswith("_id"):
        base = fk_col[:-3]
    elif fk_col.endswith("_key"):
        base = fk_col[:-4]
    else:
        base = f"{fk_col}_date"
    if not base.endswith("date"):
        base = f"{base}_date"
    candidate = base
    idx = 2
    while candidate in existing:
        candidate = f"{base}_{idx}"
        idx += 1
    return candidate


def _dim_entity_tokens(stem: str) -> set[str]:
    low = stem.lower()
    if low.startswith("dim_"):
        low = low[4:]
    elif low.startswith("dim") and len(low) > 3:
        low = low[3:]
    low = low.strip("_- ")
    tokens = {low} if low else set()
    if low.endswith("ies") and len(low) > 4:
        tokens.add(f"{low[:-3]}y")
    elif low.endswith("s") and len(low) > 3:
        tokens.add(low[:-1])
    return tokens


def _fk_name_matches_dim_pk(fcol: str, dim_stem: str, dim_pk: str) -> bool:
    """Match a fact column against a dimension PK without cross-joining generic 'id'/'key'."""
    if dim_pk in ("id", "key"):
        return any(fcol == f"{ent}_{dim_pk}" for ent in _dim_entity_tokens(dim_stem))
    return fcol == dim_pk or fcol.endswith(f"_{dim_pk}")


def _unique_display_name(raw_display: str, used: set[str]) -> str:
    if raw_display not in used:
        used.add(raw_display)
        return raw_display
    idx = 2
    while f"{raw_display} {idx}" in used:
        idx += 1
    final = f"{raw_display} {idx}"
    used.add(final)
    return final


def _build_date_table_spec(table: DiscoveredTable) -> TableSpec:
    columns: list[ColumnSpec] = []
    used_names: set[str] = set()
    prof_map = {c.name: c for c in table.profile.columns}

    for col_name in table.cleaned_df.columns:
        cp = prof_map[col_name]
        canonical = _CANONICAL_DATE_MAP.get(col_name)
        if canonical is not None:
            disp, fmt, data_cat, summ, hidden, sort_by = canonical
            used_names.add(disp)
            columns.append(
                ColumnSpec(
                    name=disp,
                    source_column=col_name,
                    data_type="dateTime" if col_name == "date" else _to_tmdl_type(cp.inferred_type),
                    is_key=(col_name == "date"),
                    is_hidden=hidden,
                    summarize_by=summ,
                    format_string=fmt,
                    data_category=data_cat,
                    sort_by_column=sort_by,
                    description=f"Calendar {disp.lower()} attribute.",
                )
            )
        else:
            disp = _unique_display_name(format_column_display_name(col_name), used_names)
            columns.append(
                ColumnSpec(
                    name=disp,
                    source_column=col_name,
                    data_type=_to_tmdl_type(cp.inferred_type),
                    is_key=False,
                    is_hidden=True,
                    summarize_by="none",
                    description=f"Date dimension key {disp}.",
                )
            )

    return TableSpec(
        name="Dim Date",
        table_kind="date",
        source_file=table.source_file,
        source_columns=list(table.cleaned_df.columns),
        columns=columns,
        is_date_table=True,
        date_column="Date",
        description="Conformed calendar date dimension loaded from dataset folder.",
        hierarchies=[
            HierarchySpec(
                name="Calendar",
                levels=[
                    HierarchyLevelSpec(name="Year", column="Year"),
                    HierarchyLevelSpec(name="Quarter", column="Quarter"),
                    HierarchyLevelSpec(name="Month", column="MonthName"),
                    HierarchyLevelSpec(name="Date", column="Date"),
                ],
            )
        ],
    )


def _build_dim_table_spec(table: DiscoveredTable) -> TableSpec:
    columns: list[ColumnSpec] = []
    used_names: set[str] = set()
    prof_map = {c.name: c for c in table.profile.columns}
    has_descriptive_col = any(c != table.pk_col for c in table.cleaned_df.columns)

    for col_name in table.cleaned_df.columns:
        cp = prof_map[col_name]
        disp = _unique_display_name(format_column_display_name(col_name), used_names)
        is_key = col_name == table.pk_col
        is_surrogate_key = is_key and (col_name == "id" or col_name.endswith(("_id", "_key")))
        tmdl_type = _to_tmdl_type(cp.inferred_type)
        if cp.inferred_type == "geo" and (
            "lat" in col_name.lower() or "lon" in col_name.lower() or "lng" in col_name.lower()
        ):
            tmdl_type = "double"
        columns.append(
            ColumnSpec(
                name=disp,
                source_column=col_name,
                data_type=tmdl_type,
                is_key=is_key,
                is_hidden=is_surrogate_key and has_descriptive_col,
                summarize_by="none",
                data_category=_infer_data_category(col_name, cp.inferred_type),
                description=f"{table.table_name} attribute {disp}.",
            )
        )

    return TableSpec(
        name=table.table_name,
        table_kind="dimension",
        source_file=table.source_file,
        source_columns=list(table.cleaned_df.columns),
        columns=columns,
        description=f"Dimension table {table.table_name}.",
    )


def _build_fact_table_spec(table: DiscoveredTable) -> TableSpec:
    columns: list[ColumnSpec] = []
    used_names: set[str] = set()
    prof_map = {c.name: c for c in table.profile.columns}

    pk_candidate = _pick_pk_column(table)
    if pk_candidate in table.fk_cols:
        pk_candidate = None
    table.pk_col = pk_candidate

    for col_name in table.cleaned_df.columns:
        cp = prof_map[col_name]
        disp = _unique_display_name(format_column_display_name(col_name), used_names)
        tmdl_type = _to_tmdl_type(cp.inferred_type)
        is_fk = col_name in table.fk_cols
        is_pk = col_name == pk_candidate and not is_fk
        low = col_name.lower()

        if is_fk:
            columns.append(
                ColumnSpec(
                    name=disp,
                    source_column=col_name,
                    data_type=tmdl_type,
                    is_key=False,
                    is_hidden=True,
                    summarize_by="none",
                    format_string="yyyy-MM-dd" if tmdl_type == "dateTime" else None,
                    description=f"Foreign key column {disp}.",
                )
            )
        elif is_pk:
            columns.append(
                ColumnSpec(
                    name=disp,
                    source_column=col_name,
                    data_type=tmdl_type,
                    is_key=True,
                    is_hidden=False,
                    summarize_by="none",
                    description=f"Primary key {disp}.",
                )
            )
        elif tmdl_type == "dateTime":
            columns.append(
                ColumnSpec(
                    name=disp,
                    source_column=col_name,
                    data_type="dateTime",
                    is_key=False,
                    is_hidden=False,
                    summarize_by="none",
                    format_string="yyyy-MM-dd",
                    description=f"Date column {disp}.",
                )
            )
        elif tmdl_type in ("int64", "double"):
            is_non_additive = any(tok in low for tok in _NON_ADDITIVE_TOKENS)
            summ: SummarizeBy = "none" if is_non_additive else "sum"
            fmt = "#,0.00" if tmdl_type == "double" else "#,0"
            if is_non_additive and tmdl_type == "double":
                fmt = "0.00"
            columns.append(
                ColumnSpec(
                    name=disp,
                    source_column=col_name,
                    data_type=tmdl_type,
                    is_key=False,
                    is_hidden=False,
                    summarize_by=summ,
                    format_string=fmt,
                    description=f"Numeric metric {disp}.",
                )
            )
        else:
            columns.append(
                ColumnSpec(
                    name=disp,
                    source_column=col_name,
                    data_type=tmdl_type,
                    is_key=False,
                    is_hidden=False,
                    summarize_by="none",
                    description=f"Attribute {disp}.",
                )
            )

    return TableSpec(
        name=table.table_name,
        table_kind="fact",
        source_file=table.source_file,
        source_columns=list(table.cleaned_df.columns),
        columns=columns,
        description=f"Fact table {table.table_name}.",
    )


def load_multi_table_directory(
    directory: Path,
    *,
    source_path_default: str,
    model_name: str,
    include_sample_rows: bool = True,
    max_rows: int | None = 200_000,
) -> MultiTableBundle:
    """Load, clean, profile, and wire a directory of CSV/TSV/Parquet tables into ModelSpec."""
    files = discover_table_files(directory)
    raw_entries: list[tuple[Path, str, DiscoveredKind | None, pl.DataFrame, dict[str, Any]]] = []
    cleaning_logs: dict[str, dict[str, Any]] = {}

    used_table_names: set[str] = set()
    for path in files:
        df, _meta = load_dataset(path, max_rows=max_rows)
        raw_profile = profile_dataframe(
            df,
            dataset_name=path.stem,
            source_path=str(path),
            include_sample_rows=include_sample_rows,
        )
        cleaned_df, clog = clean_dataframe(df, raw_profile)
        cleaning_logs[path.name] = clog
        unique_tname = _unique_display_name(format_table_name(path.stem), used_table_names)
        raw_entries.append((path, unique_tname, _classify_stem(path.stem), cleaned_df, clog))

    # Assign missing kinds: ensure at least one fact and at most one date table.
    seen_date = False
    resolved_kinds: list[DiscoveredKind | None] = []
    for _path, _name, kind, _df, _clog in raw_entries:
        if kind == "date":
            if seen_date:
                resolved_kinds.append("dimension")
            else:
                seen_date = True
                resolved_kinds.append("date")
        else:
            resolved_kinds.append(kind)

    if "fact" not in resolved_kinds:
        non_date_indices = [i for i, k in enumerate(resolved_kinds) if k != "date"]
        if not non_date_indices:
            raise ValueError(f"No fact table candidate found in {directory}")
        # Precompute PK candidates for each non-date table so FK-heavy tables beat larger dims.
        pk_by_idx: dict[int, tuple[str, str]] = {}
        for i in non_date_indices:
            df_i = raw_entries[i][3]
            stem_i = raw_entries[i][0].stem
            for col_i in df_i.columns:
                dt_i = df_i.schema[col_i]
                if not (dt_i.is_integer() or dt_i == pl.Utf8):
                    continue
                s_i = df_i.get_column(col_i)
                if (
                    df_i.height > 0
                    and s_i.null_count() == 0
                    and s_i.n_unique() == df_i.height
                    and (col_i == "id" or col_i.endswith(("_id", "_key")))
                ):
                    pk_by_idx[i] = (stem_i, col_i)
                    break

        def _fact_score(idx: int) -> tuple[int, int, int]:
            df_i = raw_entries[idx][3]
            fk_hits = 0
            for other_idx, (other_stem, other_pk) in pk_by_idx.items():
                if other_idx == idx:
                    continue
                if any(_fk_name_matches_dim_pk(c, other_stem, other_pk) for c in df_i.columns):
                    fk_hits += 1
            num_cols = sum(
                1
                for c in df_i.columns
                if df_i.schema[c].is_numeric() and not c.endswith(("_id", "_key"))
            )
            return (fk_hits, num_cols, df_i.height)

        best_idx = max(non_date_indices, key=_fact_score)
        resolved_kinds[best_idx] = "fact"

    tables: list[DiscoveredTable] = []
    for (path, raw_table_name, _orig_kind, raw_cleaned_df, clog), kind in zip(
        raw_entries, resolved_kinds, strict=True
    ):
        final_kind: DiscoveredKind = kind or "dimension"
        table_df = raw_cleaned_df
        resolved_name = raw_table_name
        date_col: str | None = None
        date_id_col: str | None = None
        if final_kind == "date":
            norm_df, date_col, date_id_col = _normalize_date_table(table_df)
            if date_col is None:
                final_kind = "dimension"
            else:
                table_df = norm_df
                resolved_name = "Dim Date"
        prof = profile_dataframe(
            table_df,
            dataset_name=path.stem,
            source_path=source_path_default,
            include_sample_rows=include_sample_rows,
        )
        tables.append(
            DiscoveredTable(
                path=path,
                source_file=path.name,
                table_name=resolved_name,
                table_kind=final_kind,
                cleaned_df=table_df,
                cleaning_log=clog,
                profile=prof,
                date_col=date_col,
                date_id_col=date_id_col,
            )
        )

    date_table = next((t for t in tables if t.table_kind == "date"), None)
    dim_tables = [t for t in tables if t.table_kind == "dimension"]
    fact_tables = [t for t in tables if t.table_kind == "fact"]
    primary_fact = max(fact_tables, key=lambda t: (t.cleaned_df.height, t.cleaned_df.width))

    for dim in dim_tables:
        dim.pk_col = _pick_pk_column(dim)

    # Discover relationships and derive date columns for YYYYMMDD surrogate date keys.
    rel_candidates: list[tuple[DiscoveredTable, str, str, str, bool, dict[str, Any]]] = []
    for fact in fact_tables:
        fact_modified = False
        active_date_rel_added = False

        if (
            date_table is not None
            and date_table.date_id_col is not None
            and date_table.date_col is not None
        ):
            id_col = date_table.date_id_col
            date_map_df = date_table.cleaned_df.select(
                pl.col(id_col).cast(pl.Int64).alias(id_col),
                pl.col(date_table.date_col).alias("__mapped_date"),
            )
            for fcol in list(fact.cleaned_df.columns):
                if fcol == id_col or fcol.endswith(("_date_id", "_date_key")):
                    if not fact.cleaned_df.schema[fcol].is_integer():
                        continue
                    overlap, f_uniq, orphans, ratio = _overlap_stats(
                        fact.cleaned_df, fcol, date_table.cleaned_df, id_col
                    )
                    if overlap == 0 or ratio < 0.5:
                        continue
                    derived_col = _derive_date_col_name(fcol, set(fact.cleaned_df.columns))
                    fact_dtype = fact.cleaned_df.schema[fcol]
                    join_df = (
                        fact.cleaned_df.with_columns(pl.col(fcol).cast(pl.Int64).alias("__fk_i64"))
                        if fact_dtype != pl.Int64
                        else fact.cleaned_df.with_columns(pl.col(fcol).alias("__fk_i64"))
                    )
                    fact.cleaned_df = (
                        join_df.join(
                            date_map_df.rename({id_col: "__fk_i64"}),
                            on="__fk_i64",
                            how="left",
                        )
                        .drop("__fk_i64")
                        .rename({"__mapped_date": derived_col})
                    )
                    fact.fk_cols.add(fcol)
                    fact.fk_cols.add(derived_col)
                    fact_modified = True
                    is_active = not active_date_rel_added
                    active_date_rel_added = True
                    diag = {
                        "from_table": fact.table_name,
                        "from_column": derived_col,
                        "derived_from": fcol,
                        "to_table": "Dim Date",
                        "to_column": "date",
                        "distinct_overlap": overlap,
                        "fact_distinct": f_uniq,
                        "orphans": orphans,
                        "overlap_pct": round(ratio * 100.0, 2),
                        "is_active": is_active,
                    }
                    rel_candidates.append((fact, derived_col, "Dim Date", "Date", is_active, diag))

        # Direct date/datetime relationships when no integer date-FK bridge matched.
        if not active_date_rel_added:
            for fcol in fact.cleaned_df.columns:
                dtype = fact.cleaned_df.schema[fcol]
                if dtype == pl.Date or isinstance(dtype, pl.Datetime):
                    is_active = not active_date_rel_added
                    active_date_rel_added = True
                    diag = {
                        "from_table": fact.table_name,
                        "from_column": fcol,
                        "to_table": "Dim Date",
                        "to_column": "date",
                        "is_active": is_active,
                    }
                    rel_candidates.append((fact, fcol, "Dim Date", "Date", is_active, diag))

        if fact_modified:
            fact.profile = profile_dataframe(
                fact.cleaned_df,
                dataset_name=fact.path.stem,
                source_path=source_path_default,
                include_sample_rows=include_sample_rows,
            )

        # Dimension table FK matching
        active_dim_pairs: set[str] = set()
        for dim in dim_tables:
            if dim.pk_col is None:
                continue
            dim_dtype = dim.cleaned_df.schema[dim.pk_col]
            for fcol in fact.cleaned_df.columns:
                if fcol in fact.fk_cols:
                    continue
                if not _fk_name_matches_dim_pk(fcol, dim.path.stem, dim.pk_col):
                    continue
                if not _dtypes_compatible(fact.cleaned_df.schema[fcol], dim_dtype):
                    continue
                overlap, f_uniq, orphans, ratio = _overlap_stats(
                    fact.cleaned_df, fcol, dim.cleaned_df, dim.pk_col
                )
                if overlap == 0 or ratio < 0.5:
                    continue
                fact.fk_cols.add(fcol)
                is_active = dim.table_name not in active_dim_pairs
                active_dim_pairs.add(dim.table_name)
                diag = {
                    "from_table": fact.table_name,
                    "from_column": fcol,
                    "to_table": dim.table_name,
                    "to_column": dim.pk_col,
                    "distinct_overlap": overlap,
                    "fact_distinct": f_uniq,
                    "orphans": orphans,
                    "overlap_pct": round(ratio * 100.0, 2),
                    "is_active": is_active,
                }
                rel_candidates.append((fact, fcol, dim.table_name, dim.pk_col, is_active, diag))

    # Build TableSpecs
    table_specs: list[TableSpec] = []
    col_display_by_src: dict[str, dict[str, str]] = {}

    for fact in fact_tables:
        spec = _build_fact_table_spec(fact)
        table_specs.append(spec)
        col_display_by_src[spec.name] = {c.source_column: c.name for c in spec.columns}

    for dim in dim_tables:
        spec = _build_dim_table_spec(dim)
        table_specs.append(spec)
        col_display_by_src[spec.name] = {c.source_column: c.name for c in spec.columns}

    has_date_rel = any(to_tbl == "Dim Date" for _, _, to_tbl, _, _, _ in rel_candidates)
    if date_table is not None:
        date_spec = _build_date_table_spec(date_table)
        table_specs.append(date_spec)
        col_display_by_src[date_spec.name] = {c.source_column: c.name for c in date_spec.columns}
    elif has_date_rel:
        date_spec = _build_dim_date_table()
        table_specs.append(date_spec)
        col_display_by_src[date_spec.name] = {c.source_column: c.name for c in date_spec.columns}

    table_specs.append(
        TableSpec(
            name="_Measures",
            table_kind="measures",
            columns=[],
            description="Dedicated measures table for all model KPIs.",
        )
    )

    relationships: list[RelationshipSpec] = []
    diagnostics: list[dict[str, Any]] = []
    for idx, (fact, fcol, to_tbl, to_col_src, is_active, diag) in enumerate(rel_candidates):
        from_disp = col_display_by_src[fact.table_name][fcol]
        to_disp = "Date" if to_tbl == "Dim Date" else col_display_by_src[to_tbl][to_col_src]
        rel_name = f"rel_{idx}_{fact.table_name.replace(' ', '_')}_{to_tbl.replace(' ', '_')}"
        relationships.append(
            RelationshipSpec(
                name=rel_name,
                from_table=fact.table_name,
                from_column=from_disp,
                to_table=to_tbl,
                to_column=to_disp,
                is_active=is_active,
            )
        )
        diagnostics.append({**diag, "from_display_column": from_disp, "to_display_column": to_disp})

    model_spec = ModelSpec(
        model_name=model_name,
        culture="en-US",
        source_path_default=source_path_default,
        tables=table_specs,
        relationships=relationships,
    )
    return MultiTableBundle(
        tables=tables,
        primary_fact=primary_fact,
        model_spec=model_spec,
        cleaning_logs=cleaning_logs,
        relationship_diagnostics=diagnostics,
    )
