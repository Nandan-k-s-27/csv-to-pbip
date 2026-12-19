"""Pydantic models for the star-schema semantic model (ModelSpec)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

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
    description: str = Field(
        default="", description="Concise 1-sentence description (max 15 words)."
    )
    sort_by_column: str | None = None

    @model_validator(mode="after")
    def _normalize_tmdl_data_type(self) -> ColumnSpec:
        # TMDL / TOM DataType enum only supports 'dateTime', not 'date'
        if self.data_type == "date":
            self.data_type = "dateTime"
        return self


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
    source_file: str | None = Field(
        default=None,
        description="Optional filename inside the SourcePath folder for multi-table models.",
    )
    source_columns: list[str] = Field(default_factory=list)
    columns: list[ColumnSpec] = Field(default_factory=list)
    hierarchies: list[HierarchySpec] = Field(default_factory=list)
    is_date_table: bool = False
    date_column: str | None = None
    description: str = Field(
        default="", description="Concise 1-sentence description (max 15 words)."
    )

    @model_validator(mode="after")
    def _validate_single_key_column(self) -> TableSpec:
        key_cols = [c.name for c in self.columns if c.is_key]
        if len(key_cols) > 1:
            raise ValueError(
                f"Table '{self.name}' has {len(key_cols)} columns with is_key=True "
                f"({key_cols}); Power BI allows at most 1 key column per table "
                "(foreign keys on fact tables must have is_key=False)."
            )
        if self.table_kind in ("fact", "dimension"):
            seen_src: dict[str, str] = {}
            for c in self.columns:
                if c.source_column in seen_src:
                    raise ValueError(
                        f"Table '{self.name}' has multiple columns ('{seen_src[c.source_column]}' "
                        f"and '{c.name}') bound to the same source_column '{c.source_column}'. "
                        "Each column in a table must have a unique source_column."
                    )
                seen_src[c.source_column] = c.name
        return self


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
