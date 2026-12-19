"""Model agent that transforms AnalysisSpec + ProfileSpec into a star-schema ModelSpec."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from csv_to_pbip.agents.base import AgentRunResult, BaseAgent, extract_prompt_section
from csv_to_pbip.agents.llm_client import LLMClient, get_mock_client
from csv_to_pbip.governance import REDACTED_SOURCE
from csv_to_pbip.specs.analysis import AnalysisSpec, ColumnAnalysis
from csv_to_pbip.specs.model import (
    ColumnSpec,
    ModelSpec,
    RelationshipSpec,
    TableSpec,
)
from csv_to_pbip.specs.model_helpers import (
    build_dim_date_table,
    infer_data_category,
    is_geo_coordinate_column,
    to_tmdl_type,
)
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec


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
            group = (
                col_a.dimension_group
                or col_a.suggested_display_name
                or col_a.name.replace("_", " ").title()
            )
            dim_groups.setdefault(group, []).append(col_a)
            continue

        tmdl_type = to_tmdl_type(prof.inferred_type)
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

    # Cap dimension tables at a clean star-schema count (max 6); keep overflow columns on Fact.
    group_items = list(dim_groups.items())
    for _group_name, overflow_cols in group_items[6:]:
        for c_a in overflow_cols:
            c_prof = prof_map[c_a.name]
            fact_columns.append(
                ColumnSpec(
                    name=c_a.suggested_display_name or c_a.name,
                    source_column=c_a.name,
                    data_type=to_tmdl_type(c_prof.inferred_type),
                    is_hidden=False,
                    summarize_by="none",
                    data_category=infer_data_category(c_a.name, c_prof.inferred_type),
                    description=c_a.rationale or f"Attribute {c_a.name}",
                )
            )
            if c_a.name not in fact_source_cols:
                fact_source_cols.append(c_a.name)

    for idx, (group_name, cols_in_group) in enumerate(group_items[:6]):
        dim_name = group_name if group_name.startswith("Dim ") else f"Dim {group_name}"
        lead_col = cols_in_group[0]
        lead_prof = prof_map[lead_col.name]
        fk_display = lead_col.suggested_display_name or lead_col.name

        # Add FK column on Fact
        fact_columns.append(
            ColumnSpec(
                name=fk_display,
                source_column=lead_col.name,
                data_type=to_tmdl_type(lead_prof.inferred_type),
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
            tmdl_t = to_tmdl_type(c_prof.inferred_type)
            if c_prof.inferred_type == "geo" and is_geo_coordinate_column(c_a.name):
                tmdl_t = "double"
            dim_cols.append(
                ColumnSpec(
                    name=c_a.suggested_display_name or c_a.name,
                    source_column=c_a.name,
                    data_type=tmdl_t,
                    is_key=(c_idx == 0),
                    is_hidden=False,
                    summarize_by="none",
                    data_category=infer_data_category(c_a.name, c_prof.inferred_type),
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

    tables_list: list[TableSpec] = [fact_table, *dim_tables]
    if any(c.data_type == "dateTime" for c in fact_columns):
        tables_list.append(build_dim_date_table())
    tables_list.append(measures_table)

    spec = ModelSpec(
        model_name=clean_title.replace(" ", "_"),
        culture="en-US",
        source_path_default=profile.source_path,
        tables=tables_list,
        relationships=relationships,
    )
    return spec.model_dump_json(indent=2)


def _repair_relationships(
    tables: list[TableSpec],
    relationships: list[RelationshipSpec],
) -> tuple[list[TableSpec], list[RelationshipSpec]]:
    """Copy affected tables when backfilling missing FK columns and deduplicate active pairs."""
    copied_tables = [
        t.model_copy(
            update={
                "columns": list(t.columns),
                "source_columns": list(t.source_columns),
            }
        )
        for t in tables
    ]
    tables_by_name = {t.name: t for t in copied_tables}
    repaired_relationships: list[RelationshipSpec] = []
    for rel in relationships:
        current_rel = rel
        from_t = tables_by_name.get(current_rel.from_table)
        to_t = tables_by_name.get(current_rel.to_table)
        if from_t is None or to_t is None:
            repaired_relationships.append(current_rel)
            continue
        from_col_names = {c.name for c in from_t.columns}
        if current_rel.from_column not in from_col_names:
            if to_t.table_kind == "date":
                date_col = next((c for c in from_t.columns if c.data_type == "dateTime"), None)
                if date_col is not None:
                    current_rel = current_rel.model_copy(update={"from_column": date_col.name})
                repaired_relationships.append(current_rel)
                continue
            to_col = next((c for c in to_t.columns if c.name == current_rel.to_column), None)
            if to_col is not None:
                existing_by_src = {c.source_column: c.name for c in from_t.columns}
                if to_col.source_column in existing_by_src:
                    current_rel = current_rel.model_copy(
                        update={"from_column": existing_by_src[to_col.source_column]}
                    )
                else:
                    from_t.columns.append(
                        ColumnSpec(
                            name=current_rel.from_column,
                            source_column=to_col.source_column,
                            data_type=to_col.data_type,
                            is_key=False,
                            is_hidden=True,
                            summarize_by="none",
                            description=f"Foreign key to {current_rel.to_table}.",
                        )
                    )
                    if to_col.source_column not in from_t.source_columns:
                        from_t.source_columns.append(to_col.source_column)
        repaired_relationships.append(current_rel)

    active_pairs: set[tuple[str, str]] = set()
    final_relationships: list[RelationshipSpec] = []
    for rel in repaired_relationships:
        current_rel = rel
        pair = (current_rel.from_table, current_rel.to_table)
        if current_rel.is_active:
            if pair in active_pairs:
                current_rel = current_rel.model_copy(update={"is_active": False})
            else:
                active_pairs.add(pair)
        final_relationships.append(current_rel)

    return copied_tables, final_relationships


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
                    new_tables.append(
                        table.model_copy(
                            update={
                                "name": "Dim Date",
                                "is_date_table": True,
                                "date_column": "Date",
                            }
                        )
                    )
                else:
                    new_tables.append(build_dim_date_table())
                has_date_table = True
            continue
        if table.table_kind == "measures":
            if not has_measures_table:
                has_measures_table = True
                new_tables.append(
                    table.model_copy(update={"name": "_Measures"})
                    if table.name != "_Measures"
                    else table
                )
            continue
        new_tables.append(table)

    new_relationships = [
        rel.model_copy(update={"to_table": "Dim Date", "to_column": "Date"})
        if rel.to_table in date_table_names
        else rel
        for rel in spec.relationships
    ]

    if not has_date_table:
        for table in new_tables:
            if table.table_kind == "fact":
                date_cols = [c for c in table.columns if c.data_type == "dateTime"]
                if date_cols:
                    new_tables.append(build_dim_date_table())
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
                columns=[],
            )
        )

    repaired_tables, final_relationships = _repair_relationships(new_tables, new_relationships)
    return spec.model_copy(update={"tables": repaired_tables, "relationships": final_relationships})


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
                a_part = extract_prompt_section(
                    user_prompt, "ANALYSIS_JSON:\n", ("\n\nPROFILE_JSON:\n",)
                )
                p_part = extract_prompt_section(user_prompt, "\n\nPROFILE_JSON:\n")
                analysis = AnalysisSpec.model_validate_json(a_part)
                profile = ProfileSpec.model_validate_json(p_part)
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
