"""Unit tests for ReportAgent, PBIR/PBIP writers, theme contrast, and layout checks."""

from __future__ import annotations

from pathlib import Path

from csv_to_pbip.agents import AnalysisAgent, DaxAgent, MockClient, ModelAgent, ReportAgent
from csv_to_pbip.compilers import (
    ACCESSIBLE_PALETTE,
    compile_pbir_report,
    compile_semantic_model,
    contrast_ratio,
    write_pbip_file,
)
from csv_to_pbip.dax_patterns import compile_measure_set
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec
from csv_to_pbip.specs.report import FieldBinding, GridPosition, PageSpec, ReportSpec, VisualSpec
from csv_to_pbip.validators.json_schema import validate_pbip_json_schemas
from csv_to_pbip.validators.layout_check import validate_report_layout


def test_accessible_palette_wcag_aa() -> None:
    for color in ACCESSIBLE_PALETTE:
        assert contrast_ratio(color, "#FFFFFF") >= 4.5


def test_layout_validator_catches_overlap_and_excess_visuals() -> None:
    v1 = VisualSpec(
        id="v1",
        title="V1",
        visual_type="card",
        grid=GridPosition(col=0, row=0, col_span=6, row_span=2),
        bindings=[FieldBinding(role="Values", entity="_Measures", property="M1", is_measure=True)],
        alt_text="V1",
    )
    v2 = VisualSpec(
        id="v2",
        title="V2",
        visual_type="card",
        grid=GridPosition(col=4, row=0, col_span=4, row_span=2),
        bindings=[FieldBinding(role="Values", entity="_Measures", property="M1", is_measure=True)],
        alt_text="V2",
    )
    bad = ReportSpec(
        report_name="Bad",
        pages=[PageSpec(id="P1", display_name="P1", visuals=[v1, v2])],
    )
    res = validate_report_layout(bad)
    assert not res.passed
    assert any("overlap" in e for e in res.errors)

    many_visuals = [
        VisualSpec(
            id=f"c{i}",
            title=f"C{i}",
            visual_type="card",
            grid=GridPosition(col=i % 12, row=i // 12, col_span=1, row_span=1),
            bindings=[
                FieldBinding(role="Values", entity="_Measures", property="M1", is_measure=True)
            ],
        )
        for i in range(9)
    ]
    too_many = ReportSpec(
        report_name="TooMany",
        pages=[PageSpec(id="P1", display_name="P1", visuals=many_visuals)],
    )
    res_many = validate_report_layout(too_many)
    assert not res_many.passed
    assert any("max 8" in e for e in res_many.errors)


def test_pbir_and_pbip_compile_and_schema_validate(tmp_path: Path) -> None:
    prof = ProfileSpec(
        dataset_name="nyc_311",
        source_path="cleaned.parquet",
        row_count=100,
        column_count=4,
        columns=[
            ColumnProfile(
                name="unique_key",
                original_name="unique_key",
                inferred_type="int",
                polars_dtype="Int64",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=100,
                cardinality_ratio=1.0,
                is_pk_candidate=True,
            ),
            ColumnProfile(
                name="created_date",
                original_name="created_date",
                inferred_type="datetime",
                polars_dtype="Datetime",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=80,
                cardinality_ratio=0.8,
            ),
            ColumnProfile(
                name="borough",
                original_name="borough",
                inferred_type="geo",
                polars_dtype="Utf8",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=5,
                cardinality_ratio=0.05,
            ),
            ColumnProfile(
                name="agency",
                original_name="agency",
                inferred_type="text",
                polars_dtype="Utf8",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=6,
                cardinality_ratio=0.06,
            ),
        ],
    )
    client = MockClient()
    analysis = AnalysisAgent(client).run(prof).spec
    model = ModelAgent(client).run(analysis, prof).spec
    mset = DaxAgent(client).run(analysis, model).spec
    compiled_measures = compile_measure_set(mset)
    report = ReportAgent(client).run(analysis, model, mset).spec

    layout_res = validate_report_layout(report)
    assert layout_res.passed, layout_res.errors

    proj_name = "Nyc311"
    pbip_dir = tmp_path / proj_name
    compile_semantic_model(model, pbip_dir / f"{proj_name}.SemanticModel", compiled_measures)
    compile_pbir_report(report, pbip_dir / f"{proj_name}.Report", f"{proj_name}.SemanticModel")
    write_pbip_file(pbip_dir, proj_name, f"{proj_name}.Report")

    schema_res = validate_pbip_json_schemas(pbip_dir)
    assert schema_res.passed, schema_res.errors
    assert schema_res.files_checked >= 15


def test_layout_validator_catches_duplicate_ids_and_empty_pages() -> None:
    assert not validate_report_layout(ReportSpec(report_name="Empty", pages=[])).passed

    v = VisualSpec(
        id="dup",
        title="Title\nLine2",
        visual_type="card",
        grid=GridPosition(col=0, row=0, col_span=4, row_span=2),
        bindings=[FieldBinding(role="Values", entity="_Measures", property="M1", is_measure=True)],
    )
    v2 = v.model_copy(update={"grid": GridPosition(col=4, row=0, col_span=4, row_span=2)})
    bad = ReportSpec(
        report_name="Dup",
        pages=[
            PageSpec(id="P1", display_name="P1", visuals=[v, v2]),
            PageSpec(id="P1", display_name="P1 Again", visuals=[]),
        ],
    )
    res = validate_report_layout(bad)
    assert not res.passed
    assert any("Duplicate page id" in e for e in res.errors)
    assert any("duplicate visual id" in e for e in res.errors)
