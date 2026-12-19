"""Model agent that transforms AnalysisSpec + ProfileSpec into a star-schema ModelSpec."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from csv_to_pbip.agents.base import AgentRunResult, BaseAgent
from csv_to_pbip.agents.llm_client import LLMClient, get_mock_client
from csv_to_pbip.governance import REDACTED_SOURCE
from csv_to_pbip.specs.analysis import AnalysisSpec, ColumnAnalysis
from csv_to_pbip.specs.model import (
    ColumnSpec,
    HierarchyLevelSpec,
    HierarchySpec,
    ModelSpec,
    RelationshipSpec,
    TableSpec,
    TmdlDataType,
)
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec


def _to_tmdl_type(inferred: str) -> TmdlDataType:
    mapping: dict[str, TmdlDataType] = {
        "int": "int64",
        "decimal": "double",
        "date": "dateTime",
        "datetime": "dateTime",
        "bool": "boolean",
        "text": "string",
        "geo": "string",
    }
    return mapping.get(inferred, "string")


def _infer_data_category(col_name: str, inferred_type: str) -> str | None:
    lower = col_name.lower()
    if inferred_type == "geo" or any(k in lower for k in ("lat", "lon", "lng", "zip", "city", "state", "borough")):
        if "lat" in lower:
            return "Latitude"
        if "lon" in lower or "lng" in lower:
            return "Longitude"
        if "zip" in lower or "postal" in lower:
            return "PostalCode"
        if "city" in lower or "borough" in lower:
            return "City"
        if "state" in lower:
            return "StateOrProvince"
        if "country" in lower:
            return "Country"
    return None


def _build_dim_date_table() -> TableSpec:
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


def build_deterministic_model_json(analysis: AnalysisSpec, profile: ProfileSpec) -> str:
    """Build a valid star-schema ModelSpec deterministically for offline/--mock mode."""
    prof_map: dict[str, ColumnProfile] = {c.name: c for c in profile.columns}
    clean_title = analysis.dataset_name.replace("_", " ").title()
    fact_name = f"Fact {clean_title}"

    fact_columns: list[ColumnSpec] = []
    fact_source_cols: list[str] = []
    fact_has_key = False
    dim_tables: list[TableSpec] = []
    relationships: list[RelationshipSpec] = []

    dim_groups: dict[str, list[ColumnAnalysis]] = {}
    geo_cols: list[ColumnAnalysis] = []

    for col_a in analysis.columns:
        if col_a.role == "ignore":
            continue
        prof = prof_map.get(col_a.name)
        if prof is None:
            continue

        if col_a.role == "geography":
            geo_cols.append(col_a)
            continue
        if col_a.role == "dimension":
            group = col_a.dimension_group or col_a.suggested_display_name or col_a.name.replace("_", " ").title()
            dim_groups.setdefault(group, []).append(col_a)
            continue

        tmdl_type = _to_tmdl_type(prof.inferred_type)
        if col_a.role == "key":
            is_primary_key = not fact_has_key
            fact_has_key = True
            fact_columns.append(
                ColumnSpec(
                    name=col_a.suggested_display_name or col_a.name,
                    source_column=col_a.name,
                    data_type=tmdl_type,
                    is_key=is_primary_key,
                    is_hidden=True,
                    summarize_by="none",
                    description=col_a.rationale or f"Primary key {col_a.name}",
                )
            )
            fact_source_cols.append(col_a.name)
        elif col_a.role == "measure":
            fmt = "#,0.00" if tmdl_type == "double" else "#,0"
            fact_columns.append(
                ColumnSpec(
                    name=col_a.suggested_display_name or col_a.name,
                    source_column=col_a.name,
                    data_type=tmdl_type,
                    is_hidden=False,
                    summarize_by="sum",
                    format_string=fmt,
                    description=col_a.rationale or f"Numeric measure {col_a.name}",
                )
            )
            fact_source_cols.append(col_a.name)
        elif col_a.role == "date":
            col_display = col_a.suggested_display_name or col_a.name
            fact_columns.append(
                ColumnSpec(
                    name=col_display,
                    source_column=col_a.name,
                    data_type="dateTime",
                    is_hidden=False,
                    summarize_by="none",
                    format_string="yyyy-MM-dd",
                    description=col_a.rationale or f"Date foreign key {col_a.name}",
                )
            )
            fact_source_cols.append(col_a.name)
            is_primary = col_a.name == analysis.primary_date_column
            relationships.append(
                RelationshipSpec(
                    name=f"rel_{fact_name.replace(' ', '_')}_{col_a.name}_Dim_Date",
                    from_table=fact_name,
                    from_column=col_display,
                    to_table="Dim Date",
                    to_column="Date",
                    is_active=is_primary,
                )
            )
        else:
            fact_columns.append(
                ColumnSpec(
                    name=col_a.suggested_display_name or col_a.name,
                    source_column=col_a.name,
                    data_type=tmdl_type,
                    is_hidden=False,
                    summarize_by="none",
                    description=col_a.rationale or f"Attribute {col_a.name}",
                )
            )
            fact_source_cols.append(col_a.name)

    if geo_cols:
        dim_groups["Geography"] = geo_cols

    # Cap dimension tables at a clean star-schema count (max 6) to avoid explosion on wide tables
    for idx, (group_name, cols_in_group) in enumerate(list(dim_groups.items())[:6]):
        dim_name = group_name if group_name.startswith("Dim ") else f"Dim {group_name}"
        lead_col = cols_in_group[0]
        lead_prof = prof_map[lead_col.name]
        fk_display = lead_col.suggested_display_name or lead_col.name

        # Add FK column on Fact
        fact_columns.append(
            ColumnSpec(
                name=fk_display,
                source_column=lead_col.name,
                data_type=_to_tmdl_type(lead_prof.inferred_type),
                is_hidden=True,
                summarize_by="none",
                description=f"Foreign key to {dim_name}.",
            )
        )
        if lead_col.name not in fact_source_cols:
            fact_source_cols.append(lead_col.name)

        dim_cols: list[ColumnSpec] = []
        dim_src_cols: list[str] = []
        for c_idx, c_a in enumerate(cols_in_group):
            c_prof = prof_map[c_a.name]
            tmdl_t = _to_tmdl_type(c_prof.inferred_type)
            if c_prof.inferred_type == "geo" and ("lat" in c_a.name.lower() or "lon" in c_a.name.lower() or "lng" in c_a.name.lower()):
                tmdl_t = "double"
            dim_cols.append(
                ColumnSpec(
                    name=c_a.suggested_display_name or c_a.name,
                    source_column=c_a.name,
                    data_type=tmdl_t,
                    is_key=(c_idx == 0),
                    is_hidden=False,
                    summarize_by="none",
                    data_category=_infer_data_category(c_a.name, c_prof.inferred_type),
                    description=c_a.rationale or f"Dimension attribute {c_a.name}",
                )
            )
            dim_src_cols.append(c_a.name)

        dim_tables.append(
            TableSpec(
                name=dim_name,
                table_kind="dimension",
                source_columns=dim_src_cols,
                columns=dim_cols,
                description=f"Dimension table for {group_name}.",
            )
        )
        relationships.append(
            RelationshipSpec(
                name=f"rel_{idx}_{fact_name.replace(' ', '_')}_{dim_name.replace(' ', '_')}",
                from_table=fact_name,
                from_column=fk_display,
                to_table=dim_name,
                to_column=lead_col.suggested_display_name or lead_col.name,
                is_active=True,
            )
        )

    date_rels_idx = [i for i, r in enumerate(relationships) if r.to_table == "Dim Date"]
    if date_rels_idx and not any(relationships[i].is_active for i in date_rels_idx):
        first_i = date_rels_idx[0]
        relationships[first_i] = relationships[first_i].model_copy(update={"is_active": True})

    fact_table = TableSpec(
        name=fact_name,
        table_kind="fact",
        source_columns=fact_source_cols,
        columns=fact_columns,
        description=f"Fact table at grain: {analysis.grain}.",
    )
    measures_table = TableSpec(
        name="_Measures",
        table_kind="measures",
        columns=[],
        description="Dedicated measures table for all model KPIs.",
    )

    spec = ModelSpec(
        model_name=clean_title.replace(" ", "_"),
        culture="en-US",
        source_path_default=profile.source_path,
        tables=[fact_table, *dim_tables, _build_dim_date_table(), measures_table],
        relationships=relationships,
    )
    return spec.model_dump_json(indent=2)


def normalize_model_spec(spec: ModelSpec) -> ModelSpec:
    """Ensure Dim Date matches m_query.py, _Measures is canonical, and relationships are valid."""
    new_tables: list[TableSpec] = []
    date_table_names: set[str] = set()
    has_date_table = False
    has_measures_table = False

    for table in spec.tables:
        if table.table_kind == "date":
            date_table_names.add(table.name)
            if not has_date_table:
                if table.source_file:
                    new_tables.append(table.model_copy(update={"name": "Dim Date", "is_date_table": True, "date_column": "Date"}))
                else:
                    new_tables.append(_build_dim_date_table())
                has_date_table = True
            continue
        if table.table_kind == "measures":
            if not has_measures_table:
                has_measures_table = True
                if table.name != "_Measures":
                    new_tables.append(table.model_copy(update={"name": "_Measures"}))
                else:
                    new_tables.append(table)
            continue
        new_tables.append(table)

    new_relationships: list[RelationshipSpec] = []
    for rel in spec.relationships:
        if rel.to_table in date_table_names:
            new_relationships.append(
                rel.model_copy(update={"to_table": "Dim Date", "to_column": "Date"})
            )
        else:
            new_relationships.append(rel)

    if not has_date_table:
        for table in new_tables:
            if table.table_kind == "fact":
                date_cols = [c for c in table.columns if c.data_type == "dateTime"]
                if date_cols:
                    new_tables.append(_build_dim_date_table())
                    if not any(
                        r.from_table == table.name and r.to_table == "Dim Date"
                        for r in new_relationships
                    ):
                        new_relationships.append(
                            RelationshipSpec(
                                name=f"{table.name.replace(' ', '_')}_to_Dim_Date",
                                from_table=table.name,
                                from_column=date_cols[0].name,
                                to_table="Dim Date",
                                to_column="Date",
                                is_active=True,
                            )
                        )
                    break

    if not has_measures_table:
        new_tables.append(
            TableSpec(
                name="_Measures",
                table_kind="measures",
                description="Dedicated table for holding model measures and KPIs.",
                columns=[
                    ColumnSpec(
                        name="DummyColumn",
                        source_column="_Placeholder",
                        data_type="string",
                        is_hidden=True,
                        summarize_by="none",
                    )
                ],
            )
        )

    # Ensure every relationship's from_column exists on from_table and never invent Dim Date's 'Date'
    tables_by_name = {t.name: t for t in new_tables}
    repaired_relationships: list[RelationshipSpec] = []
    for rel in new_relationships:
        from_t = tables_by_name.get(rel.from_table)
        to_t = tables_by_name.get(rel.to_table)
        if from_t is None or to_t is None:
            repaired_relationships.append(rel)
            continue
        from_col_names = {c.name for c in from_t.columns}
        if rel.from_column not in from_col_names:
            if to_t.table_kind == "date":
                # Match an existing dateTime column on from_t rather than inventing 'Date'
                date_col = next((c for c in from_t.columns if c.data_type == "dateTime"), None)
                if date_col is not None:
                    rel = rel.model_copy(update={"from_column": date_col.name})
                repaired_relationships.append(rel)
                continue
            to_col = next((c for c in to_t.columns if c.name == rel.to_column), None)
            if to_col is not None:
                existing_by_src = {c.source_column: c.name for c in from_t.columns}
                if to_col.source_column in existing_by_src:
                    rel = rel.model_copy(update={"from_column": existing_by_src[to_col.source_column]})
                else:
                    from_t.columns.append(
                        ColumnSpec(
                            name=rel.from_column,
                            source_column=to_col.source_column,
                            data_type=to_col.data_type,
                            is_key=False,
                            is_hidden=True,
                            summarize_by="none",
                            description=f"Foreign key to {rel.to_table}.",
                        )
                    )
                    if to_col.source_column not in from_t.source_columns:
                        from_t.source_columns.append(to_col.source_column)
        repaired_relationships.append(rel)

    # Power BI allows at most one active relationship between any (from_table, to_table) pair
    active_pairs: set[tuple[str, str]] = set()
    final_relationships: list[RelationshipSpec] = []
    for rel in repaired_relationships:
        pair = (rel.from_table, rel.to_table)
        if rel.is_active:
            if pair in active_pairs:
                rel = rel.model_copy(update={"is_active": False})
            else:
                active_pairs.add(pair)
        final_relationships.append(rel)

    return spec.model_copy(update={"tables": new_tables, "relationships": final_relationships})


class ModelAgent(BaseAgent[ModelSpec]):
    """Designs a star-schema ModelSpec from AnalysisSpec and ProfileSpec."""

    agent_name = "model"
    prompt_file = "model_v1.md"
    prompt_version = "v1"
    response_model = ModelSpec

    def __init__(self, client: LLMClient, max_retries: int = 3) -> None:
        super().__init__(client=client, max_retries=max_retries)
        mock_client = get_mock_client(client)
        if mock_client is not None and self.agent_name not in mock_client.handlers:

            def _mock_handler(_sys: str, user_prompt: str, _schema: type[BaseModel]) -> str:
                a_part = user_prompt.split("ANALYSIS_JSON:\n", 1)[1].split("\n\nPROFILE_JSON:\n", 1)[0]
                p_part = user_prompt.split("\n\nPROFILE_JSON:\n", 1)[1].split("\n\nPREVIOUS OUTPUT FAILED", 1)[0]
                analysis = AnalysisSpec.model_validate_json(a_part.strip())
                profile = ProfileSpec.model_validate_json(p_part.strip())
                return build_deterministic_model_json(analysis, profile)

            mock_client.register_handler(self.agent_name, _mock_handler)

    def run(self, analysis: AnalysisSpec, profile: ProfileSpec) -> AgentRunResult[ModelSpec]:
        """Generate a validated star-schema ModelSpec."""
        payload_a: dict[str, Any] = analysis.model_dump()
        payload_p: dict[str, Any] = profile.model_dump(exclude={"sample_rows"})
        payload_p["source_path"] = REDACTED_SOURCE
        user_prompt = (
            f"Design a star-schema ModelSpec.\n\n"
            f"ANALYSIS_JSON:\n{json.dumps(payload_a, indent=2)}\n\n"
            f"PROFILE_JSON:\n{json.dumps(payload_p, indent=2)}"
        )
        result = self.run_with_prompt(user_prompt)
        return result.model_copy(update={"spec": normalize_model_spec(result.spec)})
