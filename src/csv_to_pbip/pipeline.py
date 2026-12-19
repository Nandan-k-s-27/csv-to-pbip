"""End-to-end orchestrator: profile -> analysis -> model -> measures -> report -> compile -> validate."""

from __future__ import annotations

import json
import logging
import shutil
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
from csv_to_pbip.agents.model_agent import normalize_model_spec
from csv_to_pbip.audit import AccessLogger, AuditEvent, log_security_violation
from csv_to_pbip.compilers import compile_pbir_report, compile_semantic_model, write_pbip_file
from csv_to_pbip.dax_patterns import compile_measure_set
from csv_to_pbip.governance import (
    GovernanceAuditReport,
    GovernanceMode,
    GovernanceViolationError,
    GovernedLLMClient,
    SchemaPseudonymizer,
    build_governance_policy,
    redact_model_for_llm,
    redact_profile_for_llm,
)
from csv_to_pbip.ingest import (
    clean_dataframe,
    collect_pii_value_fingerprints,
    discover_table_files,
    load_dataset,
    load_multi_table_directory,
    profile_dataframe,
)
from csv_to_pbip.ingestion import compute_file_sha256
from csv_to_pbip.security import scan_output_payload
from csv_to_pbip.specs.profile import ProfileSpec
from csv_to_pbip.validators import ValidationReport, validate_pbip_project
from csv_to_pbip.validators.dax_patterns_lint import lint_compiled_measures
from csv_to_pbip.validators.layout_check import validate_report_bindings, validate_report_layout

logger = logging.getLogger(__name__)

DEFAULT_SOURCE_DIR = Path("input/source")
DEFAULT_STAR_SCHEMA_DIR = Path("input/star_schema")
DEFAULT_OUTPUT_DIR = Path("output")


def resolve_default_input_path(
    source_dir: Path = DEFAULT_SOURCE_DIR,
    star_schema_dir: Path = DEFAULT_STAR_SCHEMA_DIR,
) -> Path:
    """Resolve input from input/star_schema/ (if populated) or single file in input/source/."""
    if star_schema_dir.is_dir():
        try:
            star_files = discover_table_files(star_schema_dir)
            if star_files:
                return star_schema_dir
        except ValueError:
            pass

    if source_dir.is_dir():
        try:
            src_files = discover_table_files(source_dir)
        except ValueError:
            src_files = []
        if len(src_files) == 1:
            return src_files[0]
        if len(src_files) > 1:
            raise ValueError(
                f"Found {len(src_files)} dataset files in '{source_dir}'. "
                f"Keep a single file in '{source_dir}' or move multi-table Fact + Dim files "
                f"into '{star_schema_dir}'."
            )

    raise FileNotFoundError(
        f"No dataset found. Place one file in '{source_dir}' or Fact + Dim files in "
        f"'{star_schema_dir}', or pass an explicit path."
    )


def _clear_output_directory(out_dir: Path, input_path: Path) -> None:
    """Safely remove previous dashboard artifacts so new output replaces the old one."""
    resolved_out = out_dir.resolve()
    resolved_in = input_path.resolve()
    resolved_cwd = Path.cwd().resolve()
    protected = {
        resolved_cwd,
        (resolved_cwd / "src").resolve(),
        (resolved_cwd / "tests").resolve(),
        (resolved_cwd / "input").resolve(),
        (resolved_cwd / "data").resolve(),
        (resolved_cwd / ".git").resolve(),
    }
    if resolved_out in protected or resolved_out == resolved_out.parent:
        raise ValueError(f"Refusing to clear protected directory: {out_dir}")
    if resolved_in == resolved_out or resolved_out in resolved_in.parents:
        raise ValueError(f"Refusing to clear output directory containing input: {out_dir}")
    if not out_dir.exists():
        return
    for entry in list(out_dir.iterdir()):
        if entry.is_dir():
            shutil.rmtree(entry)
        else:
            entry.unlink()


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
    governance_mode: GovernanceMode = "strict"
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


def _write_cleaned_table_file(df: Any, dest: Path) -> None:
    suffix = dest.suffix.lower()
    if suffix == ".parquet":
        df.write_parquet(dest)
    elif suffix == ".tsv":
        df.write_csv(dest, separator="\t")
    else:
        df.write_csv(dest)


def run_pipeline(
    input_path: Path,
    out_dir: Path,
    *,
    mock: bool = False,
    governance: GovernanceMode = "strict",
    include_sample_rows: bool = False,
    max_rows: int | None = 200_000,
    allow_custom_dax: bool = False,
    project_name: str | None = None,
    source_path_param: str | None = None,
    replace_output: bool = True,
    llm_client: LLMClient | None = None,
) -> RunManifest:
    """Execute the full governed csv-to-pbip pipeline and validate the generated PBIP."""
    t_start = time.perf_counter()
    dataset_name = input_path.name if input_path.is_dir() else input_path.stem
    proj_name = project_name or _sanitize_project_name(dataset_name)
    policy = build_governance_policy(governance, include_sample_rows=include_sample_rows)
    effective_include_samples = policy.include_sample_rows

    if llm_client is not None:
        inner_client: LLMClient = llm_client
    elif mock or not policy.allow_network_llm:
        inner_client = MockClient()
    else:
        inner_client = GeminiClient()
    is_mock_client = isinstance(inner_client, MockClient)
    mode = "mock" if is_mock_client else "gemini"

    audit = GovernanceAuditReport(
        governance_mode=policy.mode,
        allow_network_llm=policy.allow_network_llm,
        direct_local_read=True,
        sample_rows_sent=0,
        top_values_sent=0,
        value_stats_sent=policy.include_value_stats,
        source_paths_redacted=policy.redact_paths,
        pseudonymized_schema=policy.pseudonymize_schema,
    )

    # 1. Deterministic local ingestion, cleaning & profiling (source files stay 100% local)
    t0 = time.perf_counter()
    discovered_model_spec = None
    forbidden_values: set[str] = set()
    pii_detected: dict[str, str] = {}
    if input_path.is_dir():
        data_dir = (out_dir / "data").resolve()
        effective_source = source_path_param or str(data_dir)
        source_format = "csv"
        bundle = load_multi_table_directory(
            input_path,
            source_path_default=effective_source,
            model_name=proj_name,
            include_sample_rows=effective_include_samples,
            max_rows=max_rows,
        )
        audit.source_file_count = len(bundle.tables)
        for table in bundle.tables:
            table_pii = {
                c.name: (c.pii_reason or "heuristic")
                for c in table.profile.columns
                if c.is_pii
            }
            for col_name, reason in table_pii.items():
                pii_detected[f"{table.table_name}.{col_name}"] = reason
            forbidden_values.update(
                collect_pii_value_fingerprints(table.cleaned_df, set(table_pii))
            )
        if source_path_param is None:
            if replace_output:
                _clear_output_directory(out_dir, input_path)
            data_dir.mkdir(parents=True, exist_ok=True)
            for table in bundle.tables:
                _write_cleaned_table_file(table.cleaned_df, data_dir / table.source_file)
            (data_dir / "cleaning_log.json").write_text(
                json.dumps(
                    {
                        "tables": bundle.cleaning_logs,
                        "relationships": bundle.relationship_diagnostics,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        profile: ProfileSpec = bundle.primary_fact.profile
        discovered_model_spec = normalize_model_spec(bundle.model_spec)
    else:
        df, _meta = load_dataset(input_path, max_rows=max_rows)
        csv_path = (out_dir / "data" / f"{dataset_name}.csv").resolve()
        effective_source = source_path_param or str(csv_path)
        source_format = "csv" if effective_source.lower().endswith(".csv") else "parquet"
        raw_profile: ProfileSpec = profile_dataframe(
            df,
            dataset_name=dataset_name,
            source_path=effective_source,
            include_sample_rows=effective_include_samples,
        )
        cleaned_df, cleaning_log = clean_dataframe(df, raw_profile)
        if source_path_param is None:
            if replace_output:
                _clear_output_directory(out_dir, input_path)
            csv_path.parent.mkdir(parents=True, exist_ok=True)
            cleaned_df.write_csv(csv_path)
            (out_dir / "data" / "cleaning_log.json").write_text(
                json.dumps(cleaning_log, indent=2), encoding="utf-8"
            )
        profile = profile_dataframe(
            cleaned_df,
            dataset_name=dataset_name,
            source_path=effective_source,
            include_sample_rows=effective_include_samples,
        )
        audit.source_file_count = 1
        table_pii = {c.name: (c.pii_reason or "heuristic") for c in profile.columns if c.is_pii}
        pii_detected.update(table_pii)
        forbidden_values.update(collect_pii_value_fingerprints(cleaned_df, set(table_pii)))
    prof_ms = round((time.perf_counter() - t0) * 1000, 2)

    audit.pii_columns_detected = dict(sorted(pii_detected.items()))
    client = GovernedLLMClient(
        inner_client,
        policy=policy,
        audit=audit,
        forbidden_values=frozenset(forbidden_values),
        is_mock=is_mock_client,
    )

    llm_profile = redact_profile_for_llm(profile, policy)
    pseudonymizer = SchemaPseudonymizer() if policy.pseudonymize_schema else None
    if pseudonymizer is not None:
        llm_profile = pseudonymizer.anonymize_profile(llm_profile)

    audit.sample_rows_sent = len(llm_profile.sample_rows)
    audit.top_values_sent = sum(len(c.top_values) for c in llm_profile.columns)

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
    analysis_res = AnalysisAgent(client).run(llm_profile)
    llm_analysis = analysis_res.spec
    stages["analysis"] = StageTelemetry(
        attempts=analysis_res.attempts,
        input_tokens=analysis_res.total_input_tokens,
        output_tokens=analysis_res.total_output_tokens,
        cost_usd=analysis_res.total_cost_usd,
        prompt_version=analysis_res.prompt_version,
        prompt_hashes=analysis_res.prompt_hashes,
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
    )

    # 3. Model Agent (or deterministic multi-table star-schema discovery)
    t0 = time.perf_counter()
    if discovered_model_spec is not None:
        model_spec = discovered_model_spec
        llm_model = (
            pseudonymizer.anonymize_model(model_spec)
            if pseudonymizer is not None
            else redact_model_for_llm(model_spec, redact_paths=policy.redact_paths)
        )
        stages["model"] = StageTelemetry(
            attempts=1,
            input_tokens=0,
            output_tokens=0,
            cost_usd=0.0,
            prompt_version="multi_table_discovery",
            prompt_hashes=[],
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
    else:
        model_res = ModelAgent(client).run(llm_analysis, llm_profile)
        if pseudonymizer is not None:
            llm_model = model_res.spec
            model_spec = normalize_model_spec(
                pseudonymizer.deanonymize_model(llm_model, source_path_default=effective_source)
            )
            llm_model = redact_model_for_llm(llm_model, redact_paths=policy.redact_paths)
        else:
            model_spec = model_res.spec.model_copy(
                update={"source_path_default": effective_source}
            )
            llm_model = redact_model_for_llm(model_spec, redact_paths=policy.redact_paths)
        stages["model"] = StageTelemetry(
            attempts=model_res.attempts,
            input_tokens=model_res.total_input_tokens,
            output_tokens=model_res.total_output_tokens,
            cost_usd=model_res.total_cost_usd,
            prompt_version=model_res.prompt_version,
            prompt_hashes=model_res.prompt_hashes,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    # 4. DAX Measure Agent (retry loop stays within llm_analysis / llm_model so zero leaks on retry)
    t0 = time.perf_counter()
    dax_agent = DaxAgent(client)
    dax_res = dax_agent.run(llm_analysis, llm_model)
    dax_attempts = dax_res.attempts
    dax_in_tok = dax_res.total_input_tokens
    dax_out_tok = dax_res.total_output_tokens
    dax_cost = dax_res.total_cost_usd
    dax_hashes = list(dax_res.prompt_hashes)
    compiled_measures: list[tuple[Any, str]] = []
    dax_errors: list[str] = []
    valid_cols_summary = {t.name: [c.name for c in t.columns] for t in llm_model.tables}

    for _retry in range(4):
        normalized_spec = normalize_measure_columns(dax_res.spec, llm_model)
        try:
            compiled_measures = compile_measure_set(normalized_spec, allow_custom_dax=allow_custom_dax)
            dax_lint = lint_compiled_measures(
                compiled_measures, llm_model, allow_custom_dax=allow_custom_dax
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
            f"ANALYSIS_JSON:\n{llm_analysis.model_dump_json()}\n\n"
            f"MODEL_JSON:\n{llm_model.model_dump_json()}"
        )
        dax_attempts += dax_res.attempts
        dax_in_tok += dax_res.total_input_tokens
        dax_out_tok += dax_res.total_output_tokens
        dax_cost += dax_res.total_cost_usd
        dax_hashes.extend(dax_res.prompt_hashes)
    if dax_errors:
        raise ValueError(f"DAX compilation/linting failed after retries: {dax_errors}")

    llm_measures = dax_res.spec
    real_measures = (
        normalize_measure_columns(pseudonymizer.deanonymize_measures(llm_measures), model_spec)
        if pseudonymizer is not None
        else normalize_measure_columns(llm_measures, model_spec)
    )
    compiled_measures = compile_measure_set(real_measures, allow_custom_dax=allow_custom_dax)

    stages["dax"] = StageTelemetry(
        attempts=dax_attempts,
        input_tokens=dax_in_tok,
        output_tokens=dax_out_tok,
        cost_usd=round(dax_cost, 6),
        prompt_version=dax_res.prompt_version,
        prompt_hashes=dax_hashes,
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
    )

    # 5. Report Agent (retry loop stays within llm_analysis / llm_model / llm_measures)
    t0 = time.perf_counter()
    report_agent = ReportAgent(client)
    rep_res = report_agent.run(llm_analysis, llm_model, llm_measures)
    layout_res = validate_report_layout(rep_res.spec)
    binding_res = validate_report_bindings(rep_res.spec, llm_model, llm_measures)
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
            f"ANALYSIS_JSON:\n{llm_analysis.model_dump_json()}\n\n"
            f"MODEL_JSON:\n{llm_model.model_dump_json()}\n\n"
            f"MEASURES_JSON:\n{llm_measures.model_dump_json()}"
        )
        layout_res = validate_report_layout(rep_res.spec)
        binding_res = validate_report_bindings(rep_res.spec, llm_model, llm_measures)
        rep_errors = [*layout_res.errors, *binding_res.errors]
        rep_attempts += rep_res.attempts
        rep_in_tok += rep_res.total_input_tokens
        rep_out_tok += rep_res.total_output_tokens
        rep_cost += rep_res.total_cost_usd
        rep_hashes.extend(rep_res.prompt_hashes)
    if rep_errors:
        raise ValueError(f"Report validation failed after retries: {rep_errors}")

    real_report_spec = (
        pseudonymizer.deanonymize_report(rep_res.spec)
        if pseudonymizer is not None
        else rep_res.spec
    )
    if pseudonymizer is not None:
        audit.pseudonymized_tables_count = len(pseudonymizer.table_to_token)
        audit.pseudonymized_columns_count = len(pseudonymizer.token_to_col_display)

    stages["report"] = StageTelemetry(
        attempts=rep_attempts,
        input_tokens=rep_in_tok,
        output_tokens=rep_out_tok,
        cost_usd=round(rep_cost, 6),
        prompt_version=rep_res.prompt_version,
        prompt_hashes=rep_hashes,
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
    )

    # 6. Deterministic Compilation (local only)
    if replace_output and source_path_param is not None:
        _clear_output_directory(out_dir, input_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    sm_folder = f"{proj_name}.SemanticModel"
    rep_folder = f"{proj_name}.Report"
    compile_semantic_model(
        model_spec,
        out_dir / sm_folder,
        compiled_measures=compiled_measures,
        source_format=source_format,
    )
    compile_pbir_report(real_report_spec, out_dir / rep_folder, sm_folder)
    write_pbip_file(out_dir, proj_name, rep_folder)

    # 7. Unified Validation Gate (against de-tokenized real model/measures/report)
    validation = validate_pbip_project(
        out_dir,
        model_spec=model_spec,
        compiled_measures=compiled_measures,
        report_spec=real_report_spec,
        allow_custom_dax=allow_custom_dax,
    )
    if not validation.passed:
        raise ValueError(f"PBIP validation gate failed: {validation.errors}")

    # 8. Independent output security validation + tamper-evident audit chain
    out_scan = scan_output_payload(
        {"measures": real_measures.model_dump(), "report": real_report_spec.model_dump()},
        forbidden_values=frozenset(forbidden_values),
    )
    audit_chain_logger = AccessLogger(out_dir / "audit_chain.jsonl")
    source_hash = compute_file_sha256(input_path) if input_path.is_file() else ""
    if not out_scan.passed:
        log_security_violation(
            audit_chain_logger,
            violation_type="output_security_blocked",
            dataset_id=dataset_name,
            source_file_hash=source_hash,
            policy_version=__version__,
            output_validation_result="BLOCKED",
        )
        raise GovernanceViolationError(
            out_scan.safe_message or "Output security validation blocked the generated report."
        )
    audit_chain_logger.log(
        AuditEvent(
            event_type="pipeline_generate",
            user_id="local_cli",
            tenant_id="default",
            agent_id=mode,
            dataset_id=dataset_name,
            source_file_hash=source_hash,
            approved_columns=[c.name for c in profile.columns if not c.is_pii],
            blocked_columns=list(pii_detected.keys()),
            policy_version=policy.mode,
            authorization_decision="ALLOW",
            processed_records=profile.row_count,
            transmitted_to_model=not is_mock_client,
            output_validation_result="PASSED",
        )
    )

    # Write governance audit log (hashes, counts & policy flags only — zero client data)
    audit_path = out_dir / "governance_audit.json"
    audit_path.write_text(audit.model_dump_json(indent=2) + "\n", encoding="utf-8")

    total_in = sum(s.input_tokens for s in stages.values())
    total_out = sum(s.output_tokens for s in stages.values())
    total_cost = round(sum(s.cost_usd for s in stages.values()), 6)
    total_ms = round((time.perf_counter() - t_start) * 1000, 2)

    manifest = RunManifest(
        csv_to_pbip_version=__version__,
        dataset_name=dataset_name,
        project_name=proj_name,
        mode=mode,
        governance_mode=policy.mode,
        include_sample_rows=effective_include_samples,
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
        "governance": policy.mode,
        "tokens": total_in + total_out,
        "cost_usd": total_cost,
        "duration_ms": total_ms,
        "passed": validation.passed,
    }
    logger.info(json.dumps(log_payload))
    return manifest
