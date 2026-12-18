"""End-to-end orchestrator: profile -> analysis -> model -> measures -> report -> compile -> validate."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from csv_to_pbip import __version__
from csv_to_pbip.agents import (
    AnalysisAgent,
    DaxAgent,
    GeminiClient,
    LLMClient,
    MockClient,
    ModelAgent,
    ReportAgent,
)
from csv_to_pbip.agents.dax_agent import normalize_measure_columns
from csv_to_pbip.compilers import compile_pbir_report, compile_semantic_model, write_pbip_file
from csv_to_pbip.dax_patterns import compile_measure_set
from csv_to_pbip.ingest import (
    clean_dataframe,
    load_dataset,
    profile_dataframe,
)
from csv_to_pbip.specs.profile import ProfileSpec
from csv_to_pbip.validators import ValidationReport, validate_pbip_project
from csv_to_pbip.validators.dax_patterns_lint import lint_compiled_measures
from csv_to_pbip.validators.layout_check import validate_report_bindings, validate_report_layout

logger = logging.getLogger(__name__)


class StageTelemetry(BaseModel):
    """Per-stage execution metrics."""

    attempts: int
    input_tokens: int
    output_tokens: int
    cost_usd: float
    prompt_version: str
    prompt_hashes: list[str]
    duration_ms: float


class RunManifest(BaseModel):
    """Run manifest written to run_manifest.json for reproducibility and observability."""

    csv_to_pbip_version: str
    dataset_name: str
    project_name: str
    mode: str
    include_sample_rows: bool
    stages: dict[str, StageTelemetry] = Field(default_factory=dict)
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cost_usd: float = 0.0
    total_duration_ms: float = 0.0
    validation: ValidationReport


def _sanitize_project_name(raw: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in raw)
    parts = [p for p in cleaned.replace("-", "_").split("_") if p]
    return "".join(p.capitalize() for p in parts) or "Project"


def run_pipeline(
    input_path: Path,
    out_dir: Path,
    *,
    mock: bool = False,
    include_sample_rows: bool = True,
    max_rows: int | None = 200_000,
    allow_custom_dax: bool = False,
    project_name: str | None = None,
    source_path_param: str | None = None,
    llm_client: LLMClient | None = None,
) -> RunManifest:
    """Execute the full csv-to-pbip pipeline and validate the generated PBIP."""
    t_start = time.perf_counter()
    dataset_name = input_path.stem
    proj_name = project_name or _sanitize_project_name(dataset_name)
    client: LLMClient = llm_client or (MockClient() if mock else GeminiClient())
    mode = "mock" if isinstance(client, MockClient) else "gemini"

    # 1. Deterministic ingestion, cleaning & profiling
    t0 = time.perf_counter()
    df, _meta = load_dataset(input_path, max_rows=max_rows)
    csv_path = (out_dir / "data" / f"{dataset_name}.csv").resolve()
    effective_source = source_path_param or str(csv_path)
    source_format = "csv" if effective_source.lower().endswith(".csv") else "parquet"
    raw_profile: ProfileSpec = profile_dataframe(
        df,
        dataset_name=dataset_name,
        source_path=effective_source,
        include_sample_rows=include_sample_rows,
    )
    cleaned_df, cleaning_log = clean_dataframe(df, raw_profile)
    if source_path_param is None:
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        cleaned_df.write_csv(csv_path)
        (out_dir / "data" / "cleaning_log.json").write_text(
            json.dumps(cleaning_log, indent=2), encoding="utf-8"
        )
    profile: ProfileSpec = profile_dataframe(
        cleaned_df,
        dataset_name=dataset_name,
        source_path=effective_source,
        include_sample_rows=include_sample_rows,
    )
    prof_ms = round((time.perf_counter() - t0) * 1000, 2)

    stages: dict[str, StageTelemetry] = {
        "profile": StageTelemetry(
            attempts=1,
            input_tokens=0,
            output_tokens=0,
            cost_usd=0.0,
            prompt_version="deterministic",
            prompt_hashes=[],
            duration_ms=prof_ms,
        )
    }

    # 2. Analysis Agent
    t0 = time.perf_counter()
    analysis_res = AnalysisAgent(client).run(profile)
    analysis = analysis_res.spec
    stages["analysis"] = StageTelemetry(
        attempts=analysis_res.attempts,
        input_tokens=analysis_res.total_input_tokens,
        output_tokens=analysis_res.total_output_tokens,
        cost_usd=analysis_res.total_cost_usd,
        prompt_version=analysis_res.prompt_version,
        prompt_hashes=analysis_res.prompt_hashes,
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
    )

    # 3. Model Agent
    t0 = time.perf_counter()
    model_res = ModelAgent(client).run(analysis, profile)
    model_spec = model_res.spec
    stages["model"] = StageTelemetry(
        attempts=model_res.attempts,
        input_tokens=model_res.total_input_tokens,
        output_tokens=model_res.total_output_tokens,
        cost_usd=model_res.total_cost_usd,
        prompt_version=model_res.prompt_version,
        prompt_hashes=model_res.prompt_hashes,
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
    )

    # 4. DAX Measure Agent (with compile + lint retry loop up to 3 retries)
    t0 = time.perf_counter()
    dax_agent = DaxAgent(client)
    dax_res = dax_agent.run(analysis, model_spec)
    dax_attempts = dax_res.attempts
    dax_in_tok = dax_res.total_input_tokens
    dax_out_tok = dax_res.total_output_tokens
    dax_cost = dax_res.total_cost_usd
    dax_hashes = list(dax_res.prompt_hashes)
    compiled_measures: list[tuple[Any, str]] = []
    dax_errors: list[str] = []
    valid_cols_summary = {t.name: [c.name for c in t.columns] for t in model_spec.tables}

    for _retry in range(4):
        normalized_spec = normalize_measure_columns(dax_res.spec, model_spec)
        try:
            compiled_measures = compile_measure_set(normalized_spec, allow_custom_dax=allow_custom_dax)
            dax_lint = lint_compiled_measures(
                compiled_measures, model_spec, allow_custom_dax=allow_custom_dax
            )
            if dax_lint.passed:
                dax_res = dax_res.model_copy(update={"spec": normalized_spec})
                dax_errors = []
                break
            dax_errors = dax_lint.errors
        except ValueError as exc:
            dax_errors = [str(exc)]

        if _retry == 3:
            break
        err_feedback = "\n".join(dax_errors)
        dax_res = dax_agent.run_with_prompt(
            f"Fix DAX errors:\n{err_feedback}\n\n"
            f"VALID_COLUMNS_BY_TABLE:\n{json.dumps(valid_cols_summary)}\n\n"
            f"ANALYSIS_JSON:\n{analysis.model_dump_json()}\n\n"
            f"MODEL_JSON:\n{model_spec.model_dump_json()}"
        )
        dax_attempts += dax_res.attempts
        dax_in_tok += dax_res.total_input_tokens
        dax_out_tok += dax_res.total_output_tokens
        dax_cost += dax_res.total_cost_usd
        dax_hashes.extend(dax_res.prompt_hashes)
    if dax_errors:
        raise ValueError(f"DAX compilation/linting failed after retries: {dax_errors}")

    stages["dax"] = StageTelemetry(
        attempts=dax_attempts,
        input_tokens=dax_in_tok,
        output_tokens=dax_out_tok,
        cost_usd=round(dax_cost, 6),
        prompt_version=dax_res.prompt_version,
        prompt_hashes=dax_hashes,
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
    )

    # 5. Report Agent (with layout + binding retry loop up to 3 retries)
    t0 = time.perf_counter()
    report_agent = ReportAgent(client)
    rep_res = report_agent.run(analysis, model_spec, dax_res.spec)
    layout_res = validate_report_layout(rep_res.spec)
    binding_res = validate_report_bindings(rep_res.spec, model_spec, dax_res.spec)
    rep_errors = [*layout_res.errors, *binding_res.errors]
    rep_attempts = rep_res.attempts
    rep_in_tok = rep_res.total_input_tokens
    rep_out_tok = rep_res.total_output_tokens
    rep_cost = rep_res.total_cost_usd
    rep_hashes = list(rep_res.prompt_hashes)
    for _retry in range(3):
        if not rep_errors:
            break
        err_feedback = "\n".join(rep_errors)
        rep_res = report_agent.run_with_prompt(
            f"Fix report layout and field binding errors:\n{err_feedback}\n\n"
            f"ANALYSIS_JSON:\n{analysis.model_dump_json()}\n\n"
            f"MODEL_JSON:\n{model_spec.model_dump_json()}\n\n"
            f"MEASURES_JSON:\n{dax_res.spec.model_dump_json()}"
        )
        layout_res = validate_report_layout(rep_res.spec)
        binding_res = validate_report_bindings(rep_res.spec, model_spec, dax_res.spec)
        rep_errors = [*layout_res.errors, *binding_res.errors]
        rep_attempts += rep_res.attempts
        rep_in_tok += rep_res.total_input_tokens
        rep_out_tok += rep_res.total_output_tokens
        rep_cost += rep_res.total_cost_usd
        rep_hashes.extend(rep_res.prompt_hashes)
    if rep_errors:
        raise ValueError(f"Report validation failed after retries: {rep_errors}")

    stages["report"] = StageTelemetry(
        attempts=rep_attempts,
        input_tokens=rep_in_tok,
        output_tokens=rep_out_tok,
        cost_usd=round(rep_cost, 6),
        prompt_version=rep_res.prompt_version,
        prompt_hashes=rep_hashes,
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
    )

    # 6. Deterministic Compilation
    out_dir.mkdir(parents=True, exist_ok=True)
    sm_folder = f"{proj_name}.SemanticModel"
    rep_folder = f"{proj_name}.Report"
    compile_semantic_model(
        model_spec,
        out_dir / sm_folder,
        compiled_measures=compiled_measures,
        source_format=source_format,
    )
    compile_pbir_report(rep_res.spec, out_dir / rep_folder, sm_folder)
    write_pbip_file(out_dir, proj_name, rep_folder)

    # 7. Unified Validation Gate
    validation = validate_pbip_project(
        out_dir,
        model_spec=model_spec,
        compiled_measures=compiled_measures,
        report_spec=rep_res.spec,
        allow_custom_dax=allow_custom_dax,
    )
    if not validation.passed:
        raise ValueError(f"PBIP validation gate failed: {validation.errors}")

    total_in = sum(s.input_tokens for s in stages.values())
    total_out = sum(s.output_tokens for s in stages.values())
    total_cost = round(sum(s.cost_usd for s in stages.values()), 6)
    total_ms = round((time.perf_counter() - t_start) * 1000, 2)

    manifest = RunManifest(
        csv_to_pbip_version=__version__,
        dataset_name=dataset_name,
        project_name=proj_name,
        mode=mode,
        include_sample_rows=include_sample_rows,
        stages=stages,
        total_input_tokens=total_in,
        total_output_tokens=total_out,
        total_cost_usd=total_cost,
        total_duration_ms=total_ms,
        validation=validation,
    )
    manifest_path = out_dir / "run_manifest.json"
    manifest_path.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")

    log_payload: dict[str, Any] = {
        "event": "pipeline_complete",
        "project": proj_name,
        "mode": mode,
        "tokens": total_in + total_out,
        "cost_usd": total_cost,
        "duration_ms": total_ms,
        "passed": validation.passed,
    }
    logger.info(json.dumps(log_payload))
    return manifest
