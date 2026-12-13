"""Pydantic models for PBIR report layout (ReportSpec)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

VisualType = Literal[
    "card",
    "lineChart",
    "barChart",
    "columnChart",
    "donutChart",
    "tableEx",
    "slicer",
    "filledMap",
]


class GridPosition(BaseModel):
    """12-column, 8-row grid placement for a visual."""

    col: int = Field(ge=0, le=11)
    row: int = Field(ge=0, le=7)
    col_span: int = Field(ge=1, le=12)
    row_span: int = Field(ge=1, le=8)


class FieldBinding(BaseModel):
    """Binding of a model column or measure to a visual query role."""

    role: str
    entity: str
    property: str
    is_measure: bool = False


class VisualSpec(BaseModel):
    """Single visual specification on a report page."""

    id: str
    title: str
    visual_type: VisualType
    grid: GridPosition
    bindings: list[FieldBinding] = Field(default_factory=list)
    alt_text: str = ""


class PageSpec(BaseModel):
    """Single report page specification."""

    id: str
    display_name: str
    visuals: list[VisualSpec] = Field(default_factory=list)


class ReportSpec(BaseModel):
    """Complete report layout specification."""

    report_name: str
    pages: list[PageSpec] = Field(default_factory=list)
