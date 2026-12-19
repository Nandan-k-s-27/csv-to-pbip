"""Report agent that designs a multi-page ReportSpec from ModelSpec and MeasureSetSpec."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from csv_to_pbip.agents.base import AgentRunResult, BaseAgent, extract_prompt_section
from csv_to_pbip.agents.llm_client import LLMClient, get_mock_client
from csv_to_pbip.governance import redact_model_for_llm
from csv_to_pbip.specs.analysis import AnalysisSpec
from csv_to_pbip.specs.measures import MeasureSetSpec
from csv_to_pbip.specs.model import ModelSpec
from csv_to_pbip.specs.report import (
    FieldBinding,
    GridPosition,
    PageSpec,
    ReportSpec,
    VisualSpec,
)


def build_deterministic_report_json(
    analysis: AnalysisSpec,
    model: ModelSpec,
    measures: MeasureSetSpec,
) -> str:
    """Deterministically build a 4-page 12-column ReportSpec for offline/--mock mode."""
    if not model.tables:
        raise ValueError("Cannot build a report for a model with no tables.")
    fact_table = next((t for t in model.tables if t.table_kind == "fact"), model.tables[0])
    dim_tables = [t for t in model.tables if t.table_kind == "dimension"]
    dim_date = next((t for t in model.tables if t.name == "Dim Date"), None)
    dim_date_cols = {c.name for c in dim_date.columns} if dim_date else set()

    m_names = [m.name for m in measures.measures]
    primary_m = m_names[0] if m_names else "Total Records"
    secondary_m = m_names[1] if len(m_names) > 1 else primary_m
    tertiary_m = m_names[2] if len(m_names) > 2 else primary_m

    dim1 = dim_tables[0] if dim_tables else fact_table
    if not dim1.columns and not fact_table.columns:
        raise ValueError("Cannot build a report for a model with no columns.")
    dim1_col_spec = next(
        (c for c in dim1.columns if not c.is_key and not c.is_hidden),
        dim1.columns[0] if dim1.columns else fact_table.columns[0],
    )
    dim1_col = dim1_col_spec.name
    dim1_entity = dim1.name if any(c.name == dim1_col for c in dim1.columns) else fact_table.name
    dim2 = dim_tables[1] if len(dim_tables) > 1 else dim1
    dim2_col_spec = next(
        (c for c in dim2.columns if not c.is_key and not c.is_hidden),
        dim2.columns[0] if dim2.columns else dim1_col_spec,
    )
    dim2_col = dim2_col_spec.name
    dim2_entity = dim2.name if any(c.name == dim2_col for c in dim2.columns) else dim1_entity

    def _date_binding_target(preferred: str) -> tuple[str, str]:
        if dim_date is not None and preferred in dim_date_cols:
            return dim_date.name, preferred
        if dim_date is not None and dim_date.date_column in dim_date_cols:
            return dim_date.name, dim_date.date_column
        return dim1_entity, dim1_col

    trend_entity, trend_col = _date_binding_target("YearMonth")
    year_entity, year_col = _date_binding_target("Year")
    quarter_entity, quarter_col = _date_binding_target("Quarter")

    # Page 1: Overview (3 KPI cards + 1 trend/bar + 1 breakdown)
    overview_visuals: list[VisualSpec] = [
        VisualSpec(
            id="ov_card_1",
            title=primary_m,
            visual_type="card",
            grid=GridPosition(col=0, row=0, col_span=4, row_span=2),
            bindings=[
                FieldBinding(role="Values", entity="_Measures", property=primary_m, is_measure=True)
            ],
            alt_text=f"KPI card showing {primary_m}.",
        ),
        VisualSpec(
            id="ov_card_2",
            title=secondary_m,
            visual_type="card",
            grid=GridPosition(col=4, row=0, col_span=4, row_span=2),
            bindings=[
                FieldBinding(
                    role="Values", entity="_Measures", property=secondary_m, is_measure=True
                )
            ],
            alt_text=f"KPI card showing {secondary_m}.",
        ),
        VisualSpec(
            id="ov_card_3",
            title=tertiary_m,
            visual_type="card",
            grid=GridPosition(col=8, row=0, col_span=4, row_span=2),
            bindings=[
                FieldBinding(
                    role="Values", entity="_Measures", property=tertiary_m, is_measure=True
                )
            ],
            alt_text=f"KPI card showing {tertiary_m}.",
        ),
        VisualSpec(
            id="ov_trend",
            title=f"{primary_m} Over Time",
            visual_type="lineChart",
            grid=GridPosition(col=0, row=2, col_span=7, row_span=6),
            bindings=[
                FieldBinding(
                    role="Category",
                    entity=trend_entity,
                    property=trend_col,
                    is_measure=False,
                ),
                FieldBinding(role="Y", entity="_Measures", property=primary_m, is_measure=True),
            ],
            alt_text=f"Line chart of {primary_m} by month.",
        ),
        VisualSpec(
            id="ov_bar",
            title=f"{primary_m} by {dim1_col}",
            visual_type="barChart",
            grid=GridPosition(col=7, row=2, col_span=5, row_span=6),
            bindings=[
                FieldBinding(
                    role="Category", entity=dim1_entity, property=dim1_col, is_measure=False
                ),
                FieldBinding(role="Y", entity="_Measures", property=primary_m, is_measure=True),
            ],
            alt_text=f"Bar chart of {primary_m} grouped by {dim1_col}.",
        ),
    ]

    # Page 2: Trends
    ytd_m = next((n for n in m_names if "YTD" in n), primary_m)
    trends_visuals: list[VisualSpec] = [
        VisualSpec(
            id="tr_slicer_year",
            title="Filter by Year",
            visual_type="slicer",
            grid=GridPosition(col=0, row=0, col_span=3, row_span=2),
            bindings=[
                FieldBinding(
                    role="Values",
                    entity=year_entity,
                    property=year_col,
                    is_measure=False,
                )
            ],
            alt_text="Year slicer.",
        ),
        VisualSpec(
            id="tr_line_main",
            title=f"{primary_m} Monthly Trajectory",
            visual_type="lineChart",
            grid=GridPosition(col=3, row=0, col_span=9, row_span=4),
            bindings=[
                FieldBinding(
                    role="Category",
                    entity=trend_entity,
                    property=trend_col,
                    is_measure=False,
                ),
                FieldBinding(role="Y", entity="_Measures", property=primary_m, is_measure=True),
            ],
            alt_text=f"Monthly trajectory of {primary_m}.",
        ),
        VisualSpec(
            id="tr_col_ytd",
            title=f"{ytd_m} by Quarter",
            visual_type="columnChart",
            grid=GridPosition(col=0, row=4, col_span=12, row_span=4),
            bindings=[
                FieldBinding(
                    role="Category",
                    entity=quarter_entity,
                    property=quarter_col,
                    is_measure=False,
                ),
                FieldBinding(role="Y", entity="_Measures", property=ytd_m, is_measure=True),
            ],
            alt_text=f"Quarterly column chart of {ytd_m}.",
        ),
    ]

    # Page 3: Breakdown
    breakdown_visuals: list[VisualSpec] = [
        VisualSpec(
            id="bd_bar_primary",
            title=f"Top {dim1_col} by {primary_m}",
            visual_type="barChart",
            grid=GridPosition(col=0, row=0, col_span=6, row_span=8),
            bindings=[
                FieldBinding(
                    role="Category", entity=dim1_entity, property=dim1_col, is_measure=False
                ),
                FieldBinding(role="Y", entity="_Measures", property=primary_m, is_measure=True),
            ],
            alt_text=f"Horizontal bar chart comparing {dim1_col} by {primary_m}.",
        ),
        VisualSpec(
            id="bd_donut_secondary",
            title=f"Share by {dim2_col}",
            visual_type="donutChart",
            grid=GridPosition(col=6, row=0, col_span=6, row_span=8),
            bindings=[
                FieldBinding(
                    role="Category", entity=dim2_entity, property=dim2_col, is_measure=False
                ),
                FieldBinding(role="Y", entity="_Measures", property=primary_m, is_measure=True),
            ],
            alt_text=f"Donut chart showing share of {primary_m} by {dim2_col}.",
        ),
    ]

    # Page 4: Detail
    detail_bindings = [
        FieldBinding(role="Values", entity=dim1_entity, property=dim1_col, is_measure=False),
        FieldBinding(role="Values", entity="_Measures", property=primary_m, is_measure=True),
    ]
    if secondary_m != primary_m:
        detail_bindings.append(
            FieldBinding(role="Values", entity="_Measures", property=secondary_m, is_measure=True)
        )
    detail_visuals: list[VisualSpec] = [
        VisualSpec(
            id="dt_table",
            title=f"{analysis.dataset_name.replace('_', ' ').title()} Detail Table",
            visual_type="tableEx",
            grid=GridPosition(col=0, row=0, col_span=12, row_span=8),
            bindings=detail_bindings,
            alt_text="Detailed summary table.",
        )
    ]

    spec = ReportSpec(
        report_name=analysis.dataset_name.replace("_", " ").title(),
        pages=[
            PageSpec(id="Overview", display_name="Overview", visuals=overview_visuals),
            PageSpec(id="Trends", display_name="Trends", visuals=trends_visuals),
            PageSpec(id="Breakdown", display_name="Breakdown", visuals=breakdown_visuals),
            PageSpec(id="Detail", display_name="Detail", visuals=detail_visuals),
        ],
    )
    return spec.model_dump_json(indent=2)


class ReportAgent(BaseAgent[ReportSpec]):
    """Designs a multi-page ReportSpec from AnalysisSpec, ModelSpec, and MeasureSetSpec."""

    agent_name = "report"
    prompt_file = "report_v1.md"
    prompt_version = "v1"
    response_model = ReportSpec

    def __init__(self, client: LLMClient, max_retries: int = 3) -> None:
        super().__init__(client=client, max_retries=max_retries)
        mock_client = get_mock_client(client)
        if mock_client is not None and self.agent_name not in mock_client.handlers:

            def _mock_handler(_sys: str, user_prompt: str, _schema: type[BaseModel]) -> str:
                a_part = extract_prompt_section(
                    user_prompt, "ANALYSIS_JSON:\n", ("\n\nMODEL_JSON:\n",)
                )
                m_part = extract_prompt_section(
                    user_prompt, "\n\nMODEL_JSON:\n", ("\n\nMEASURES_JSON:\n",)
                )
                ms_part = extract_prompt_section(user_prompt, "\n\nMEASURES_JSON:\n")
                analysis = AnalysisSpec.model_validate_json(a_part)
                model = ModelSpec.model_validate_json(m_part)
                measures = MeasureSetSpec.model_validate_json(ms_part)
                return build_deterministic_report_json(analysis, model, measures)

            mock_client.register_handler(self.agent_name, _mock_handler)

    def run(
        self,
        analysis: AnalysisSpec,
        model: ModelSpec,
        measures: MeasureSetSpec,
    ) -> AgentRunResult[ReportSpec]:
        """Generate a validated ReportSpec."""
        payload_a: dict[str, Any] = analysis.model_dump()
        payload_m: dict[str, Any] = redact_model_for_llm(model).model_dump()
        payload_ms: dict[str, Any] = measures.model_dump()
        user_prompt = (
            f"Design a 4-page ReportSpec.\n\n"
            f"ANALYSIS_JSON:\n{json.dumps(payload_a, indent=2)}\n\n"
            f"MODEL_JSON:\n{json.dumps(payload_m, indent=2)}\n\n"
            f"MEASURES_JSON:\n{json.dumps(payload_ms, indent=2)}"
        )
        return self.run_with_prompt(user_prompt)
