"""Shared deterministic helpers for building and typing ModelSpec objects."""

from __future__ import annotations

import re

from csv_to_pbip.specs.model import (
    ColumnSpec,
    HierarchyLevelSpec,
    HierarchySpec,
    TableSpec,
    TmdlDataType,
)

_TMDL_TYPE_MAP: dict[str, TmdlDataType] = {
    "int": "int64",
    "decimal": "double",
    "date": "dateTime",
    "datetime": "dateTime",
    "bool": "boolean",
    "text": "string",
    "geo": "string",
}

_GEO_CATEGORY_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|[^a-z0-9])(lat|latitude)(?:$|[^a-z0-9])"), "Latitude"),
    (re.compile(r"(?:^|[^a-z0-9])(lon|lng|longitude)(?:$|[^a-z0-9])"), "Longitude"),
    (
        re.compile(
            r"(?:^|[^a-z0-9])(zip|zipcode|zip_code|postal|postal_code|postcode)(?:$|[^a-z0-9])"
        ),
        "PostalCode",
    ),
    (re.compile(r"(?:^|[^a-z0-9])(city|borough|town|municipality)(?:$|[^a-z0-9])"), "City"),
    (re.compile(r"(?:^|[^a-z0-9])(state|province)(?:$|[^a-z0-9])"), "StateOrProvince"),
    (re.compile(r"(?:^|[^a-z0-9])(country|nation)(?:$|[^a-z0-9])"), "Country"),
]

_COORD_PATTERN = re.compile(r"(?:^|[^a-z0-9])(lat|latitude|lon|lng|longitude)(?:$|[^a-z0-9])")


def to_tmdl_type(inferred: str) -> TmdlDataType:
    """Map a ProfileSpec inferred_type string to a valid TMDL dataType."""
    return _TMDL_TYPE_MAP.get(inferred, "string")


def infer_data_category(col_name: str, inferred_type: str) -> str | None:
    """Infer a Power BI dataCategory using token boundaries (avoids 'platform'->'lat')."""
    lower = col_name.lower()
    for pattern, category in _GEO_CATEGORY_PATTERNS:
        if pattern.search(lower):
            return category
    _ = inferred_type
    return None


def is_geo_coordinate_column(col_name: str) -> bool:
    """Return True if column name represents a latitude/longitude coordinate token."""
    return bool(_COORD_PATTERN.search(col_name.lower()))


def build_dim_date_table() -> TableSpec:
    """Build the canonical conformed Dim Date table matching m_query.py."""
    return TableSpec(
        name="Dim Date",
        table_kind="date",
        is_date_table=True,
        date_column="Date",
        description="Conformed calendar date dimension marked as the model date table.",
        columns=[
            ColumnSpec(
                name="Date",
                source_column="Date",
                data_type="dateTime",
                is_key=True,
                is_hidden=False,
                summarize_by="none",
                format_string="yyyy-MM-dd",
                data_category="Time",
                description="Calendar date primary key.",
            ),
            ColumnSpec(
                name="Year",
                source_column="Year",
                data_type="int64",
                summarize_by="none",
                format_string="0",
                description="Calendar year.",
            ),
            ColumnSpec(
                name="Quarter",
                source_column="Quarter",
                data_type="string",
                summarize_by="none",
                description="Calendar quarter label (Q1-Q4).",
            ),
            ColumnSpec(
                name="MonthNumber",
                source_column="MonthNumber",
                data_type="int64",
                is_hidden=True,
                summarize_by="none",
                description="Numeric month 1-12 for sorting.",
            ),
            ColumnSpec(
                name="MonthName",
                source_column="MonthName",
                data_type="string",
                summarize_by="none",
                sort_by_column="MonthNumber",
                description="Calendar month name.",
            ),
            ColumnSpec(
                name="YearMonth",
                source_column="YearMonth",
                data_type="string",
                summarize_by="none",
                description="Year-Month label (YYYY-MM).",
            ),
        ],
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
