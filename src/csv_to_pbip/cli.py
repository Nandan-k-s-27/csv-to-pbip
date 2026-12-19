"""CLI entrypoint for csv-to-pbip."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Literal

import polars as pl
import typer

from csv_to_pbip import __version__
from csv_to_pbip.audit import (
    AccessLogger,
    AuditEvent,
    build_governance_report,
    format_report_markdown,
)
from csv_to_pbip.governance import (
    GovernanceMode,
    build_governance_policy,
    redact_profile_for_llm,
)
from csv_to_pbip.governance_fw import (
    AccessRequest,
    PolicyEnforcementEngine,
    PresidioEngine,
    Principal,
    classify_dataset,
    load_governance_config,
    load_security_config,
)
from csv_to_pbip.ingest import load_dataset, profile_dataframe
from csv_to_pbip.ingestion import open_governed_source
from csv_to_pbip.pipeline import (
    DEFAULT_OUTPUT_DIR,
    resolve_default_input_path,
    run_pipeline,
)
from csv_to_pbip.profiling import profile_batches
from csv_to_pbip.security import scan_dataframe_for_injection
from csv_to_pbip.validators import validate_pbip_project

app = typer.Typer(
    name="csv-to-pbip",
    help="Compile CSV/Parquet datasets into validated Power BI Projects (PBIP).",
    no_args_is_help=True,
)


def load_dotenv(env_path: Path | None = None) -> None:
    """Load key=value pairs from .env into os.environ without overwriting existing vars."""
    path = env_path or (Path.cwd() / ".env")
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip("\"'")
        if key and value:
            os.environ.setdefault(key, value)


@app.callback()
def _cli_init() -> None:
    """Initialize CLI environment from .env if present."""
    load_dotenv()


@app.command()
def version() -> None:
    """Print the csv-to-pbip version."""
    typer.echo(f"csv-to-pbip {__version__}")


@app.command()
def profile(
    file: Annotated[Path, typer.Argument(help="Path to CSV, TSV, or Parquet dataset.")],
    out: Annotated[
        Path | None, typer.Option("--out", help="Optional output path for profile.json.")
    ] = None,
    sample_rows: Annotated[
        bool,
        typer.Option(
            "--sample-rows/--no-sample-rows",
            help="Include sample rows in profile output (requires --governance standard).",
        ),
    ] = False,
    governance: Annotated[
        GovernanceMode,
        typer.Option(
            "--governance",
            help="Data governance mode: strict (default), zero_knowledge, airgap, or standard.",
        ),
    ] = "strict",
    max_rows: Annotated[int | None, typer.Option("--max-rows", help="Max rows to read.")] = 200_000,
) -> None:
    """Deterministically profile a CSV/TSV/Parquet file into profile.json."""
    policy = build_governance_policy(governance, include_sample_rows=sample_rows)
    df, _ = load_dataset(file, max_rows=max_rows)
    prof = profile_dataframe(
        df,
        dataset_name=file.stem,
        source_path=str(file),
        include_sample_rows=policy.include_sample_rows,
    )
    prof = redact_profile_for_llm(prof, policy)
    payload = prof.model_dump_json(indent=2)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload + "\n", encoding="utf-8")
        typer.echo(f"Wrote profile to {out}")
    else:
        typer.echo(payload)


@app.command()
def validate(
    pbip_dir: Annotated[Path, typer.Argument(help="Path to PBIP project directory.")],
) -> None:
    """Validate an existing PBIP project against schemas, TMDL structure, and integrity."""
    report = validate_pbip_project(pbip_dir)
    typer.echo(report.model_dump_json(indent=2))
    if not report.passed:
        raise typer.Exit(code=1)


@app.command()
def generate(
    file: Annotated[
        Path | None,
        typer.Argument(
            help="Optional CSV/TSV/Parquet file or star-schema directory. "
            "Omit to auto-detect input/star_schema/ or input/source/.",
        ),
    ] = None,
    out: Annotated[
        Path,
        typer.Option("--out", help="Single Power BI PBIP output directory (replaced each run)."),
    ] = DEFAULT_OUTPUT_DIR,
    mock: Annotated[
        bool, typer.Option("--mock", help="Run offline with deterministic mock LLM.")
    ] = False,
    governance: Annotated[
        GovernanceMode,
        typer.Option(
            "--governance",
            help="Data governance mode: strict (default), zero_knowledge, airgap, or standard.",
        ),
    ] = "strict",
    sample_rows: Annotated[
        bool,
        typer.Option(
            "--sample-rows/--no-sample-rows",
            help="Allow sending sample rows to the LLM (requires --governance standard).",
        ),
    ] = False,
    replace: Annotated[
        bool,
        typer.Option("--replace/--no-replace", help="Replace previous contents of --out."),
    ] = True,
    max_rows: Annotated[
        int | None, typer.Option("--max-rows", help="Max rows to profile.")
    ] = 200_000,
    allow_custom_dax: Annotated[
        bool, typer.Option("--allow-custom-dax", help="Allow free-form DAX expressions.")
    ] = False,
    project_name: Annotated[
        str | None, typer.Option("--project-name", help="Override PBIP project name.")
    ] = None,
) -> None:
    """Generate a validated Power BI Project (PBIP) from a dataset file or directory."""
    resolved_input = file if file is not None else resolve_default_input_path()
    manifest = run_pipeline(
        input_path=resolved_input,
        out_dir=out,
        mock=mock,
        governance=governance,
        include_sample_rows=sample_rows,
        max_rows=max_rows,
        allow_custom_dax=allow_custom_dax,
        project_name=project_name,
        replace_output=replace,
    )
    typer.echo(
        f"Generated PBIP '{manifest.project_name}' at {out} "
        f"(governance={manifest.governance_mode}, "
        f"files={manifest.validation.files_checked}, "
        f"measures={manifest.validation.measures_checked}, "
        f"passed={manifest.validation.passed})"
    )


@app.command()
def govern(
    file: Annotated[Path, typer.Argument(help="Path to CSV, TSV, or Parquet file to govern.")],
    tenant: Annotated[str, typer.Option("--tenant", help="Tenant identifier.")] = "default",
    user: Annotated[str, typer.Option("--user", help="Requesting user or agent ID.")] = "cli_user",
    role: Annotated[str, typer.Option("--role", help="RBAC role name.")] = "analyst",
    purpose: Annotated[str, typer.Option("--purpose", help="ABAC access purpose.")] = "analytics",
    log: Annotated[
        Path | None,
        typer.Option(
            "--log", help="Path to hash-chained JSONL audit log (defaults to config/security.yaml)."
        ),
    ] = None,
) -> None:
    """Run ingestion, safe profiling, classification, PII scan, and policy evaluation.

    Note: local CLI dry-runs self-grant ownership on the inspected file to report policy actions.
    """
    gov_cfg = load_governance_config()
    sec_cfg = load_security_config()
    ing_cfg = sec_cfg.ingestion
    effective_log = log or Path(str(sec_cfg.audit.get("log_path", "audit/governance_events.jsonl")))
    is_parquet = file.suffix.lower() == ".parquet"
    batch_rows = int(
        ing_cfg.get("parquet_batch_rows", 10_000)
        if is_parquet
        else ing_cfg.get("csv_chunk_rows", 10_000)
    )
    handle = open_governed_source(
        file,
        tenant_id=tenant,
        chunk_rows=batch_rows,
        max_scan_rows=int(ing_cfg.get("max_scan_rows", 200_000)),
        max_file_size_mb=float(ing_cfg.get("max_file_size_mb", 500.0)),
    )
    sample_cap = 5_000
    sampled_chunks: list[pl.DataFrame] = []
    sampled_rows = 0

    def _capture_and_yield() -> Iterator[pl.DataFrame]:
        nonlocal sampled_rows
        for batch in handle.iter_batches():
            if sampled_rows < sample_cap:
                take = min(batch.height, sample_cap - sampled_rows)
                if take > 0:
                    sampled_chunks.append(batch.head(take))
                    sampled_rows += take
            yield batch

    prof = profile_batches(
        _capture_and_yield(),
        dataset_id=handle.integrity.dataset_id,
        file_format=handle.format_info.detected_format,
        scan_complete=handle.scan_complete,
        malformed_rows=handle.malformed_rows,
        formula_cells_detected=handle.formula_cells_detected,
        script_cells_detected=handle.script_cells_detected,
    )
    sample_df = (
        pl.concat(sampled_chunks, how="vertical_relaxed") if sampled_chunks else pl.DataFrame()
    )
    presidio_cfg = sec_cfg.presidio
    presidio = PresidioEngine(
        enabled_if_installed=bool(presidio_cfg.get("enabled_if_installed", True)),
        language=str(presidio_cfg.get("language", "en")),
        score_threshold=float(presidio_cfg.get("score_threshold", 0.5)),
    )
    cls_report = classify_dataset(
        sample_df,
        dataset_id=handle.integrity.dataset_id,
        config=gov_cfg,
        engine=presidio,
        scan_complete=handle.scan_complete,
        tenant_id=tenant,
        uncertainty_threshold=gov_cfg.abac.uncertainty_threshold,
    )
    inj_report = scan_dataframe_for_injection(sample_df, metadata=handle.parquet_metadata)
    engine = PolicyEnforcementEngine(gov_cfg)
    principal = Principal(
        user_id=user,
        role=role,
        tenant_id=tenant,
        dataset_grants=frozenset({handle.integrity.dataset_id}),
    )
    decision = engine.evaluate(
        AccessRequest(
            principal=principal,
            dataset_id=handle.integrity.dataset_id,
            dataset_tenant_id=tenant,
            dataset_owner_id=user,
            requested_columns=list(cls_report.columns),
            purpose=purpose,
        ),
        cls_report,
    )
    AccessLogger(effective_log).log(
        AuditEvent(
            event_type="govern_scan",
            user_id=user,
            tenant_id=tenant,
            dataset_id=handle.integrity.dataset_id,
            source_file_hash=handle.integrity.sha256,
            requested_columns=list(cls_report.columns),
            approved_columns=decision.approved_columns,
            masked_columns=decision.masked_columns,
            tokenized_columns=decision.tokenized_columns,
            blocked_columns=decision.blocked_columns,
            policy_version=decision.policy_version,
            authorization_decision="ALLOW" if decision.allowed else "DENY",
            processed_records=prof.row_count,
            transmitted_to_model=False,
        )
    )
    schema_val = handle.schema_validation
    schema_valid = schema_val.valid if schema_val is not None else False
    typer.echo(
        json.dumps(
            {
                "dataset_id": handle.integrity.dataset_id,
                "sha256": handle.integrity.sha256,
                "scan_status": prof.scan_status,
                "schema_validation": schema_val.model_dump() if schema_val is not None else None,
                "presidio_status": presidio.status().model_dump(),
                "profile": prof.model_dump(),
                "classification": cls_report.model_dump(),
                "prompt_injection_scan": inj_report.model_dump(),
                "policy_decision": decision.model_dump(),
            },
            indent=2,
        )
    )
    if not decision.allowed or not inj_report.clean or not schema_valid:
        raise typer.Exit(code=1)


@app.command()
def audit(
    log: Annotated[
        Path, typer.Option("--log", help="Path to tamper-evident JSONL audit log.")
    ] = Path("audit/governance_events.jsonl"),
    fmt: Annotated[
        Literal["json", "markdown"],
        typer.Option("--format", help="Output format: json or markdown."),
    ] = "markdown",
) -> None:
    """Display real governance metrics and verify SHA-256 hash-chain integrity."""
    report = build_governance_report(log)
    if fmt == "json":
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(format_report_markdown(report))
    if not report.chain_valid:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
