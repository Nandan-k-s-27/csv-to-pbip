"""CLI entrypoint for csv-to-pbip."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated

import typer

from csv_to_pbip import __version__
from csv_to_pbip.governance import (
    GovernanceMode,
    build_governance_policy,
    redact_profile_for_llm,
)
from csv_to_pbip.ingest import load_dataset, profile_dataframe
from csv_to_pbip.pipeline import (
    DEFAULT_OUTPUT_DIR,
    resolve_default_input_path,
    run_pipeline,
)
from csv_to_pbip.validators import validate_pbip_project

app = typer.Typer(
    name="csv-to-pbip",
    help="Compile CSV/Parquet datasets into validated Power BI Projects (PBIP).",
    no_args_is_help=True,
)


def _load_dotenv(env_path: Path | None = None) -> None:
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
    _load_dotenv()


@app.command()
def version() -> None:
    """Print the csv-to-pbip version."""
    typer.echo(f"csv-to-pbip {__version__}")


@app.command()
def profile(
    file: Annotated[Path, typer.Argument(help="Path to CSV, TSV, or Parquet dataset.")],
    out: Annotated[Path | None, typer.Option("--out", help="Optional output path for profile.json.")] = None,
    no_sample_rows: Annotated[
        bool, typer.Option("--no-sample-rows", help="Exclude sample rows from profile output.")
    ] = True,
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
    policy = build_governance_policy(governance, include_sample_rows=not no_sample_rows)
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
    mock: Annotated[bool, typer.Option("--mock", help="Run offline with deterministic mock LLM.")] = False,
    governance: Annotated[
        GovernanceMode,
        typer.Option(
            "--governance",
            help="Data governance mode: strict (default), zero_knowledge, airgap, or standard.",
        ),
    ] = "strict",
    no_sample_rows: Annotated[
        bool, typer.Option("--no-sample-rows", help="Do not send sample rows to the LLM.")
    ] = True,
    replace: Annotated[
        bool,
        typer.Option("--replace/--no-replace", help="Replace previous contents of --out."),
    ] = True,
    max_rows: Annotated[int | None, typer.Option("--max-rows", help="Max rows to profile.")] = 200_000,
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
        include_sample_rows=not no_sample_rows,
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


if __name__ == "__main__":
    app()
