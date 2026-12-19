"""DAX Measure agent that selects parameterized DAX patterns into MeasureSetSpec."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel

from csv_to_pbip.agents.base import AgentRunResult, BaseAgent, extract_prompt_section
from csv_to_pbip.agents.llm_client import LLMClient, get_mock_client
from csv_to_pbip.governance import redact_model_for_llm
from csv_to_pbip.specs.analysis import AnalysisSpec
from csv_to_pbip.specs.measures import MeasureDefinitionSpec, MeasureSetSpec
from csv_to_pbip.specs.model import ModelSpec

_START_DATE_RE = re.compile(r"\b(?:created|start|started|opened|pickup)\b", re.IGNORECASE)
_END_DATE_RE = re.compile(r"\b(?:closed|end|ended|resolved|completed|dropoff)\b", re.IGNORECASE)


def build_deterministic_measures_json(analysis: AnalysisSpec, model: ModelSpec) -> str:
    """Deterministically select pattern-based DAX measures for offline/--mock mode."""
    _ = analysis
    fact_table = next((t for t in model.tables if t.table_kind == "fact"), model.tables[0])
    dim_tables = [t for t in model.tables if t.table_kind == "dimension"]
    has_dim_date = any(t.name == "Dim Date" and t.is_date_table for t in model.tables)

    measures: list[MeasureDefinitionSpec] = [
        MeasureDefinitionSpec(
            name="Total Records",
            pattern="row_count",
            table="_Measures",
            base_table=fact_table.name,
            format_string="#,0",
            display_folder="Volume",
            description=f"Total number of rows in {fact_table.name}.",
        )
    ]

    # Base sum/avg for numeric measure columns
    numeric_cols = [c for c in fact_table.columns if c.summarize_by == "sum"]
    for col in numeric_cols[:4]:
        measures.append(
            MeasureDefinitionSpec(
                name=f"Total {col.name}",
                pattern="sum",
                table="_Measures",
                base_table=fact_table.name,
                column=col.name,
                format_string=col.format_string or "#,0.00",
                display_folder="Base Metrics",
                description=f"Sum of {col.name}.",
            )
        )
        measures.append(
            MeasureDefinitionSpec(
                name=f"Avg {col.name}",
                pattern="average",
                table="_Measures",
                base_table=fact_table.name,
                column=col.name,
                format_string=col.format_string or "#,0.00",
                display_folder="Base Metrics",
                description=f"Average of {col.name}.",
            )
        )

    # Distinct count on primary key if present
    pk_cols = [c for c in fact_table.columns if c.is_key]
    if pk_cols:
        measures.append(
            MeasureDefinitionSpec(
                name=f"Distinct {pk_cols[0].name}",
                pattern="distinct_count",
                table="_Measures",
                base_table=fact_table.name,
                column=pk_cols[0].name,
                format_string="#,0",
                display_folder="Volume",
                description=f"Distinct count of {pk_cols[0].name}.",
            )
        )

    # Time intelligence against primary measure
    primary_measure = f"Total {numeric_cols[0].name}" if numeric_cols else "Total Records"
    primary_fmt = (numeric_cols[0].format_string or "#,0.00") if numeric_cols else "#,0"
    if has_dim_date:
        measures.extend(
            [
                MeasureDefinitionSpec(
                    name=f"{primary_measure} YTD",
                    pattern="ytd",
                    table="_Measures",
                    numerator_measure=primary_measure,
                    date_column="Date",
                    format_string=primary_fmt,
                    display_folder="Time Intelligence",
                    description=f"Year-to-date {primary_measure}.",
                ),
                MeasureDefinitionSpec(
                    name=f"{primary_measure} MTD",
                    pattern="mtd",
                    table="_Measures",
                    numerator_measure=primary_measure,
                    date_column="Date",
                    format_string=primary_fmt,
                    display_folder="Time Intelligence",
                    description=f"Month-to-date {primary_measure}.",
                ),
                MeasureDefinitionSpec(
                    name=f"{primary_measure} PY",
                    pattern="prior_year",
                    table="_Measures",
                    numerator_measure=primary_measure,
                    date_column="Date",
                    format_string=primary_fmt,
                    display_folder="Time Intelligence",
                    description=f"Prior year {primary_measure}.",
                ),
                MeasureDefinitionSpec(
                    name=f"{primary_measure} YoY %",
                    pattern="yoy_pct",
                    table="_Measures",
                    numerator_measure=primary_measure,
                    date_column="Date",
                    format_string="0.0%",
                    display_folder="Time Intelligence",
                    description=f"Year-over-year percentage change for {primary_measure}.",
                ),
            ]
        )

    # % of Total & Rank for first dimension (prefer descriptive non-key column)
    if dim_tables and dim_tables[0].columns:
        d_table = dim_tables[0]
        d_col = next(
            (c for c in d_table.columns if not c.is_key and not c.is_hidden), d_table.columns[0]
        )
        measures.append(
            MeasureDefinitionSpec(
                name=f"{primary_measure} % of Total",
                pattern="pct_of_total",
                table="_Measures",
                numerator_measure=primary_measure,
                category_table=d_table.name,
                dimension_column=d_col.name,
                format_string="0.0%",
                display_folder="Share & Ranking",
                description=f"Share of {primary_measure} across {d_table.name}[{d_col.name}].",
            )
        )

    # Domain KPIs for service-request / ticket datasets (created + closed dates)
    date_cols = [c for c in fact_table.columns if c.data_type == "dateTime"]
    created_col = next((c for c in date_cols if _START_DATE_RE.search(c.name)), None)
    closed_col = next(
        (
            c
            for c in date_cols
            if (created_col is None or c.name != created_col.name) and _END_DATE_RE.search(c.name)
        ),
        None,
    )
    if created_col and closed_col:
        measures.extend(
            [
                MeasureDefinitionSpec(
                    name="Avg Resolution Hours",
                    pattern="avg_duration_hours",
                    table="_Measures",
                    base_table=fact_table.name,
                    start_date_column=created_col.name,
                    end_date_column=closed_col.name,
                    format_string="#,0.0",
                    display_folder="Service KPIs",
                    description="Average elapsed hours between start and completion timestamps.",
                ),
                MeasureDefinitionSpec(
                    name="% Closed Within 48h SLA",
                    pattern="sla_pct",
                    table="_Measures",
                    base_table=fact_table.name,
                    start_date_column=created_col.name,
                    end_date_column=closed_col.name,
                    sla_hours=48.0,
                    format_string="0.0%",
                    display_folder="Service KPIs",
                    description="Percentage of closed records resolved within 48 hours.",
                ),
            ]
        )

    return MeasureSetSpec(measures=measures).model_dump_json(indent=2)


_TIME_INTEL_PATTERNS = frozenset({"mtd", "qtd", "ytd", "prior_year", "yoy_pct", "rolling_12m"})


def normalize_measure_columns(measure_set: MeasureSetSpec, model: ModelSpec) -> MeasureSetSpec:
    """Resolve table casing, source_column refs, and Dim Date date_column to ModelSpec names."""
    table_name_lookup: dict[str, str] = {t.name.lower(): t.name for t in model.tables}
    lookup: dict[str, dict[str, str]] = {}
    exact_names: dict[str, set[str]] = {}
    dim_date_table = next((t for t in model.tables if t.name == "Dim Date"), None)
    dim_date_col = (
        dim_date_table.date_column if (dim_date_table and dim_date_table.date_column) else "Date"
    )
    dim_date_cols = {c.name for c in dim_date_table.columns} if dim_date_table else {"Date"}

    for table in model.tables:
        t_exact: set[str] = set()
        t_map: dict[str, str] = {}
        for col in table.columns:
            t_exact.add(col.name)
            t_map[col.name.lower()] = col.name
            t_map.setdefault(col.source_column, col.name)
            t_map.setdefault(col.source_column.lower(), col.name)
        exact_names[table.name] = t_exact
        lookup[table.name] = t_map

    def _resolve_table(table_name: str | None) -> str | None:
        if not table_name:
            return table_name
        if table_name in exact_names:
            return table_name
        return table_name_lookup.get(table_name.lower(), table_name)

    def _resolve(table_name: str | None, col_name: str | None) -> str | None:
        if not table_name or not col_name:
            return col_name
        if col_name in exact_names.get(table_name, set()):
            return col_name
        t_map = lookup.get(table_name, {})
        return t_map.get(col_name) or t_map.get(col_name.lower()) or col_name

    updated: list[MeasureDefinitionSpec] = []
    for m in measure_set.measures:
        new_base = _resolve_table(m.base_table)
        new_cat = _resolve_table(m.category_table)
        new_col = _resolve(new_base, m.column)
        new_start = _resolve(new_base, m.start_date_column)
        new_end = _resolve(new_base, m.end_date_column)
        new_dim = _resolve(new_cat, m.dimension_column)
        new_date_col = m.date_column
        if m.pattern in _TIME_INTEL_PATTERNS and (
            not new_date_col or new_date_col not in dim_date_cols
        ):
            new_date_col = dim_date_col
        if (new_base, new_cat, new_col, new_start, new_end, new_dim, new_date_col) != (
            m.base_table,
            m.category_table,
            m.column,
            m.start_date_column,
            m.end_date_column,
            m.dimension_column,
            m.date_column,
        ):
            updated.append(
                m.model_copy(
                    update={
                        "base_table": new_base,
                        "category_table": new_cat,
                        "column": new_col,
                        "start_date_column": new_start,
                        "end_date_column": new_end,
                        "dimension_column": new_dim,
                        "date_column": new_date_col,
                    }
                )
            )
        else:
            updated.append(m)
    return measure_set.model_copy(update={"measures": updated})


class DaxAgent(BaseAgent[MeasureSetSpec]):
    """Selects parameterized DAX patterns for ModelSpec."""

    agent_name = "dax"
    prompt_file = "dax_v1.md"
    prompt_version = "v1"
    response_model = MeasureSetSpec

    def __init__(self, client: LLMClient, max_retries: int = 3) -> None:
        super().__init__(client=client, max_retries=max_retries)
        mock_client = get_mock_client(client)
        if mock_client is not None and self.agent_name not in mock_client.handlers:

            def _mock_handler(_sys: str, user_prompt: str, _schema: type[BaseModel]) -> str:
                a_part = extract_prompt_section(
                    user_prompt, "ANALYSIS_JSON:\n", ("\n\nMODEL_JSON:\n",)
                )
                m_part = extract_prompt_section(user_prompt, "\n\nMODEL_JSON:\n")
                analysis = AnalysisSpec.model_validate_json(a_part)
                model = ModelSpec.model_validate_json(m_part)
                return build_deterministic_measures_json(analysis, model)

            mock_client.register_handler(self.agent_name, _mock_handler)

    def run(self, analysis: AnalysisSpec, model: ModelSpec) -> AgentRunResult[MeasureSetSpec]:
        """Generate a validated MeasureSetSpec."""
        payload_a: dict[str, Any] = analysis.model_dump()
        payload_m: dict[str, Any] = redact_model_for_llm(model).model_dump()
        user_prompt = (
            f"Select DAX patterns for this semantic model.\n\n"
            f"ANALYSIS_JSON:\n{json.dumps(payload_a, indent=2)}\n\n"
            f"MODEL_JSON:\n{json.dumps(payload_m, indent=2)}"
        )
        return self.run_with_prompt(user_prompt)
