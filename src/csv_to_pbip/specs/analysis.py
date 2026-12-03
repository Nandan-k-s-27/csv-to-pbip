"""Pydantic models for dataset semantic analysis (AnalysisSpec)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

ColumnRole = Literal["key", "dimension", "measure", "date", "geography", "attribute", "ignore"]
Additivity = Literal["additive", "semi_additive", "non_additive", "not_applicable"]


class ColumnAnalysis(BaseModel):
    """Semantic classification of a single dataset column."""

    name: str
    role: ColumnRole
    additivity: Additivity = "not_applicable"
    rationale: str = ""
    suggested_display_name: str = ""
    dimension_group: str | None = None


class CandidateKPI(BaseModel):
    """Domain-relevant KPI proposed during analysis."""

    name: str
    description: str
    formula_hint: str
    required_columns: list[str] = Field(default_factory=list)


class AnalysisSpec(BaseModel):
    """Structured semantic analysis of a profiled dataset."""

    dataset_name: str
    domain: str
    grain: str
    primary_date_column: str | None = None
    secondary_date_columns: list[str] = Field(default_factory=list)
    columns: list[ColumnAnalysis]
    candidate_kpis: list[CandidateKPI] = Field(default_factory=list)
    sanity_overrides: list[str] = Field(default_factory=list)
