"""Pydantic models for the star-schema semantic model (ModelSpec)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

TmdlDataType = Literal["int64", "double", "decimal", "string", "boolean", "dateTime", "date"]
SummarizeBy = Literal["none", "sum", "count", "distinctCount", "min", "max", "average"]
TableKind = Literal["fact", "dimension", "date", "measures"]


class ColumnSpec(BaseModel):
    """TMDL column specification."""

    name: str
    source_column: str
    data_type: TmdlDataType
    is_key: bool = False
    is_hidden: bool = False
    summarize_by: SummarizeBy = "none"
    format_string: str | None = None
    data_category: str | None = None
    display_folder: str | None = None
    description: str = ""
    sort_by_column: str | None = None


class HierarchyLevelSpec(BaseModel):
    """Single level in a TMDL hierarchy."""

    name: str
    column: str


class HierarchySpec(BaseModel):
    """TMDL hierarchy specification."""

    name: str
    levels: list[HierarchyLevelSpec] = Field(default_factory=list)


class TableSpec(BaseModel):
    """TMDL table specification."""

    name: str
    table_kind: TableKind
    source_columns: list[str] = Field(default_factory=list)
    columns: list[ColumnSpec] = Field(default_factory=list)
    hierarchies: list[HierarchySpec] = Field(default_factory=list)
    is_date_table: bool = False
    date_column: str | None = None
    description: str = ""


class RelationshipSpec(BaseModel):
    """TMDL relationship specification (star-schema many-to-one, single-direction)."""

    name: str
    from_table: str
    from_column: str
    to_table: str
    to_column: str
    cardinality: Literal["manyToOne"] = "manyToOne"
    cross_filtering_behavior: Literal["oneDirection"] = "oneDirection"
    is_active: bool = True


class ModelSpec(BaseModel):
    """Complete star-schema semantic model specification."""

    model_name: str
    culture: str = "en-US"
    source_path_default: str
    tables: list[TableSpec]
    relationships: list[RelationshipSpec] = Field(default_factory=list)
