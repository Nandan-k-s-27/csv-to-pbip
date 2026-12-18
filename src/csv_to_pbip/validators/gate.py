"""Unified validation gate combining all PBIP, PBIR, TMDL, DAX, and layout checks."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from csv_to_pbip.specs.measures import MeasureDefinitionSpec
from csv_to_pbip.specs.model import ModelSpec
from csv_to_pbip.specs.report import ReportSpec
from csv_to_pbip.validators.dax_patterns_lint import lint_compiled_measures
from csv_to_pbip.validators.integrity import validate_pbip_integrity
from csv_to_pbip.validators.json_schema import validate_pbip_json_schemas
from csv_to_pbip.validators.layout_check import validate_report_layout
from csv_to_pbip.validators.tmdl_check import TmdlParseResult, parse_and_validate_tmdl


class ValidationReport(BaseModel):
    """Unified validation report for a generated or existing PBIP project."""

    passed: bool
    schema_valid: bool
    tmdl_valid: bool
    integrity_valid: bool
    dax_lint_valid: bool = True
    layout_valid: bool = True
    files_checked: int = 0
    visual_fields_checked: int = 0
    measures_checked: int = 0
    errors: list[str] = Field(default_factory=list)


def validate_pbip_project(
    pbip_dir: Path,
    model_spec: ModelSpec | None = None,
    compiled_measures: list[tuple[MeasureDefinitionSpec, str]] | None = None,
    report_spec: ReportSpec | None = None,
    allow_custom_dax: bool = False,
) -> ValidationReport:
    """Run all validators against a PBIP project directory."""
    errors: list[str] = []

    schema_res = validate_pbip_json_schemas(pbip_dir)
    if not schema_res.passed:
        errors.extend(schema_res.errors)

    sm_dirs = sorted(pbip_dir.glob("*.SemanticModel"))
    tmdl_valid = False
    tmdl_res: TmdlParseResult | None = None
    if sm_dirs:
        tmdl_res = parse_and_validate_tmdl(sm_dirs[0], expected_model=model_spec)
        tmdl_valid = tmdl_res.passed
        if not tmdl_res.passed:
            errors.extend(tmdl_res.errors)
    else:
        errors.append("Missing *.SemanticModel directory")

    integrity_res = validate_pbip_integrity(pbip_dir, tmdl_result=tmdl_res)
    if not integrity_res.passed:
        errors.extend(integrity_res.errors)

    dax_valid = True
    measures_checked = 0
    if compiled_measures is not None and model_spec is not None:
        dax_res = lint_compiled_measures(
            compiled_measures, model_spec, allow_custom_dax=allow_custom_dax
        )
        dax_valid = dax_res.passed
        measures_checked = dax_res.total_measures
        if not dax_res.passed:
            errors.extend(dax_res.errors)

    layout_valid = True
    if report_spec is not None:
        layout_res = validate_report_layout(report_spec)
        layout_valid = layout_res.passed
        if not layout_res.passed:
            errors.extend(layout_res.errors)

    return ValidationReport(
        passed=len(errors) == 0,
        schema_valid=schema_res.passed,
        tmdl_valid=tmdl_valid,
        integrity_valid=integrity_res.passed,
        dax_lint_valid=dax_valid,
        layout_valid=layout_valid,
        files_checked=schema_res.files_checked,
        visual_fields_checked=integrity_res.visual_fields_checked,
        measures_checked=measures_checked,
        errors=errors,
    )
