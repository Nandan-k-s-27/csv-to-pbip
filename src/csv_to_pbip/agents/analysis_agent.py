"""Analysis agent and deterministic rule-based sanity layer."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from csv_to_pbip.agents.base import AgentRunResult, BaseAgent
from csv_to_pbip.agents.llm_client import LLMClient, get_mock_client
from csv_to_pbip.governance import REDACTED_SOURCE
from csv_to_pbip.specs.analysis import AnalysisSpec, CandidateKPI, ColumnAnalysis, ColumnRole
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec


def apply_sanity_layer(analysis: AnalysisSpec, profile: ProfileSpec) -> AnalysisSpec:
    """Override LLM classifications whenever they contradict deterministic profile facts."""
    prof_map: dict[str, ColumnProfile] = {c.name: c for c in profile.columns}
    overrides: list[str] = list(analysis.sanity_overrides)
    updated_cols: list[ColumnAnalysis] = []

    for col_a in analysis.columns:
        prof = prof_map.get(col_a.name)
        if prof is None:
            updated_cols.append(col_a)
            continue

        role: ColumnRole = col_a.role
        # Rule 1: Constant columns cannot be keys or measures
        if "constant" in prof.quality_flags and role in ("key", "measure"):
            overrides.append(f"{col_a.name}: {role} -> ignore (constant column)")
            role = "ignore"

        # Rule 2: High-null columns (>= 50% nulls) cannot be keys
        if prof.null_pct >= 50.0 and role == "key":
            overrides.append(f"{col_a.name}: key -> attribute (null_pct={prof.null_pct}%)")
            role = "attribute"

        # Rule 3: Non-numeric columns cannot be measures
        if role == "measure" and prof.inferred_type not in ("int", "decimal"):
            new_role: ColumnRole = "date" if prof.inferred_type in ("date", "datetime") else "dimension"
            overrides.append(
                f"{col_a.name}: measure -> {new_role} (inferred_type={prof.inferred_type})"
            )
            role = new_role

        # Rule 4: PII columns must never be keys or measures
        if prof.is_pii and role in ("key", "measure", "dimension"):
            overrides.append(f"{col_a.name}: {role} -> ignore (PII flagged: {prof.pii_reason})")
            role = "ignore"

        # Rule 5: Date/datetime columns should be role='date' unless ignored
        if prof.inferred_type in ("date", "datetime") and role not in ("date", "ignore"):
            overrides.append(f"{col_a.name}: {role} -> date (inferred_type={prof.inferred_type})")
            role = "date"

        updated_cols.append(
            col_a.model_copy(
                update={
                    "role": role,
                    "additivity": "additive" if role == "measure" else "not_applicable",
                }
            )
        )

    return analysis.model_copy(update={"columns": updated_cols, "sanity_overrides": overrides})


def build_deterministic_analysis_json(profile: ProfileSpec) -> str:
    """Deterministic mock analysis generator for offline/--mock execution."""
    cols: list[ColumnAnalysis] = []
    date_cols: list[str] = []
    measure_cols: list[str] = []

    for cp in profile.columns:
        display = cp.name.replace("_", " ").title()
        if cp.is_pii or "constant" in cp.quality_flags:
            role: ColumnRole = "ignore"
        elif cp.inferred_type in ("date", "datetime"):
            role = "date"
            date_cols.append(cp.name)
        elif cp.is_pk_candidate or "id" in cp.pattern_flags:
            role = "key" if cp.null_pct < 50.0 else "attribute"
        elif cp.inferred_type == "geo" or any(
            f in cp.pattern_flags for f in ("lat", "long", "zip")
        ):
            role = "geography"
        elif cp.inferred_type in ("int", "decimal"):
            role = "measure"
            measure_cols.append(cp.name)
        elif cp.distinct_count <= 200 or cp.cardinality_ratio <= 0.2:
            role = "dimension"
        else:
            role = "attribute"

        cols.append(
            ColumnAnalysis(
                name=cp.name,
                role=role,
                additivity="additive" if role == "measure" else "not_applicable",
                rationale=f"Inferred from type={cp.inferred_type}, distinct={cp.distinct_count}",
                suggested_display_name=display,
            )
        )

    primary_date = date_cols[0] if date_cols else None
    secondary_dates = date_cols[1:] if len(date_cols) > 1 else []
    kpis: list[CandidateKPI] = [
        CandidateKPI(
            name="Total Records",
            description="Total row count",
            formula_hint="COUNTROWS(Fact)",
            required_columns=[],
        )
    ]
    kpis.extend(
        CandidateKPI(
            name=f"Total {m.replace('_', ' ').title()}",
            description=f"Sum of {m}",
            formula_hint=f"SUM({m})",
            required_columns=[m],
        )
        for m in measure_cols[:3]
    )

    spec = AnalysisSpec(
        dataset_name=profile.dataset_name,
        domain=f"{profile.dataset_name.replace('_', ' ').title()} Analytics",
        grain=f"One row per {profile.dataset_name} record",
        primary_date_column=primary_date,
        secondary_date_columns=secondary_dates,
        columns=cols,
        candidate_kpis=kpis,
    )
    return spec.model_dump_json(indent=2)


class AnalysisAgent(BaseAgent[AnalysisSpec]):
    """Analyzes a ProfileSpec into a sanity-checked AnalysisSpec."""

    agent_name = "analysis"
    prompt_file = "analysis_v1.md"
    prompt_version = "v1"
    response_model = AnalysisSpec

    def __init__(self, client: LLMClient, max_retries: int = 3) -> None:
        super().__init__(client=client, max_retries=max_retries)
        mock_client = get_mock_client(client)
        if mock_client is not None and self.agent_name not in mock_client.handlers:

            def _mock_handler(_sys: str, user_prompt: str, _schema: type[BaseModel]) -> str:
                marker = "PROFILE_JSON:\n"
                raw = user_prompt.split(marker, 1)[1] if marker in user_prompt else user_prompt
                raw = raw.split("\n\nPREVIOUS OUTPUT FAILED", 1)[0].strip()
                prof = ProfileSpec.model_validate_json(raw)
                return build_deterministic_analysis_json(prof)

            mock_client.register_handler(self.agent_name, _mock_handler)

    def run(self, profile: ProfileSpec) -> AgentRunResult[AnalysisSpec]:
        """Run analysis on ProfileSpec and apply deterministic sanity overrides."""
        # Never send unmasked data or local paths; ProfileSpec already masks PII and respects policy
        payload: dict[str, Any] = profile.model_dump()
        payload["source_path"] = REDACTED_SOURCE
        user_prompt = f"Analyze this dataset profile.\n\nPROFILE_JSON:\n{json.dumps(payload, indent=2)}"
        result = self.run_with_prompt(user_prompt)
        checked = apply_sanity_layer(result.spec, profile)
        return result.model_copy(update={"spec": checked})
