"""Unit and round-trip tests for ModelAgent and TMDL compiler."""

from __future__ import annotations

from pathlib import Path

from csv_to_pbip.agents.analysis_agent import AnalysisAgent
from csv_to_pbip.agents.llm_client import MockClient
from csv_to_pbip.agents.model_agent import ModelAgent
from csv_to_pbip.compilers.tmdl_writer import compile_semantic_model
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec
from csv_to_pbip.validators.tmdl_check import parse_and_validate_tmdl


def _sample_nyc311_like_profile() -> ProfileSpec:
    return ProfileSpec(
        dataset_name="nyc_311",
        source_path="output/nyc_311/cleaned.parquet",
        row_count=500,
        column_count=5,
        columns=[
            ColumnProfile(
                name="unique_key",
                original_name="unique_key",
                inferred_type="int",
                polars_dtype="Int64",
                row_count=500,
                null_count=0,
                null_pct=0.0,
                distinct_count=500,
                cardinality_ratio=1.0,
                is_pk_candidate=True,
                pattern_flags=["id"],
            ),
            ColumnProfile(
                name="created_date",
                original_name="created_date",
                inferred_type="datetime",
                polars_dtype="Datetime",
                row_count=500,
                null_count=0,
                null_pct=0.0,
                distinct_count=450,
                cardinality_ratio=0.9,
            ),
            ColumnProfile(
                name="closed_date",
                original_name="closed_date",
                inferred_type="datetime",
                polars_dtype="Datetime",
                row_count=500,
                null_count=25,
                null_pct=5.0,
                distinct_count=400,
                cardinality_ratio=0.8,
            ),
            ColumnProfile(
                name="borough",
                original_name="borough",
                inferred_type="geo",
                polars_dtype="Utf8",
                row_count=500,
                null_count=0,
                null_pct=0.0,
                distinct_count=5,
                cardinality_ratio=0.01,
            ),
            ColumnProfile(
                name="agency",
                original_name="agency",
                inferred_type="text",
                polars_dtype="Utf8",
                row_count=500,
                null_count=0,
                null_pct=0.0,
                distinct_count=8,
                cardinality_ratio=0.016,
            ),
        ],
    )


def test_model_agent_and_tmdl_roundtrip(tmp_path: Path) -> None:
    prof = _sample_nyc311_like_profile()
    client = MockClient()
    analysis = AnalysisAgent(client).run(prof).spec
    model_spec = ModelAgent(client).run(analysis, prof).spec

    assert any(t.name == "Dim Date" and t.is_date_table for t in model_spec.tables)
    assert any(t.name == "_Measures" for t in model_spec.tables)
    # Secondary date relationship must be inactive
    date_rels = [r for r in model_spec.relationships if r.to_table == "Dim Date"]
    assert len(date_rels) == 2
    assert sum(1 for r in date_rels if r.is_active) == 1
    assert sum(1 for r in date_rels if not r.is_active) == 1

    sm_dir = tmp_path / "Nyc311.SemanticModel"
    compile_semantic_model(model_spec, sm_dir)
    res = parse_and_validate_tmdl(sm_dir, expected_model=model_spec)
    assert res.passed, res.errors
    assert res.has_source_path_param is True


def test_tmdl_validator_catches_power_bi_format_errors(tmp_path: Path) -> None:
    defn = tmp_path / "Bad.SemanticModel" / "definition"
    tables = defn / "tables"
    tables.mkdir(parents=True)
    (defn / "database.tmdl").write_text(
        "database Retail Sales Model\n\tcompatibilityLevel: 1567\n", encoding="utf-8"
    )
    (defn / "model.tmdl").write_text(
        "model Model\n\tculture: en-US\n\nref table Fact\nref table Dim\n", encoding="utf-8"
    )
    (defn / "expressions.tmdl").write_text('expression SourcePath = "a.csv"\n', encoding="utf-8")
    (tables / "Fact.tmdl").write_text(
        "table Fact\n\tcolumn A\n\t\tdataType: date\n\t\tisKey\n\tcolumn B\n\t\tdataType: int64\n\t\tisKey\n",
        encoding="utf-8",
    )
    (tables / "Dim.tmdl").write_text(
        "table Dim\n\tcolumn K\n\t\tdataType: string\n\t\tisKey\n",
        encoding="utf-8",
    )
    (defn / "relationships.tmdl").write_text(
        "relationship r1\n\tfromColumn: Fact.A\n\ttoColumn: Dim.K\n\n"
        "relationship r2\n\tfromColumn: Fact.B\n\ttoColumn: Dim.K\n",
        encoding="utf-8",
    )
    res = parse_and_validate_tmdl(tmp_path / "Bad.SemanticModel")
    assert not res.passed
    assert any("unquoted database name" in e for e in res.errors)
    assert any("invalid TMDL dataType 'date'" in e for e in res.errors)
    assert any("multiple isKey" in e for e in res.errors)
    assert any("multiple active relationships" in e for e in res.errors)


def test_tmdl_writer_quotes_source_column_flattens_desc_and_sanitizes_filename(
    tmp_path: Path,
) -> None:
    from csv_to_pbip.specs.model import ColumnSpec, ModelSpec, TableSpec

    model = ModelSpec(
        model_name="Test Model",
        source_path_default='data/"quoted".csv',
        tables=[
            TableSpec(
                name="Fact A/B",
                table_kind="fact",
                source_columns=['Total "Rev"'],
                description="Line 1\nLine 2",
                columns=[
                    ColumnSpec(
                        name="Total Rev",
                        source_column='Total "Rev"',
                        data_type="double",
                        description="Col 1\nCol 2",
                    )
                ],
            )
        ],
    )
    sm_dir = tmp_path / "Safe.SemanticModel"
    compile_semantic_model(model, sm_dir, source_format="csv")
    tmdl_text = (sm_dir / "definition" / "tables" / "Fact A_B.tmdl").read_text(encoding="utf-8")
    assert "/// Line 1 Line 2" in tmdl_text
    assert "/// Col 1 Col 2" in tmdl_text
    assert "sourceColumn: 'Total \"Rev\"'" in tmdl_text
    assert '"en-US"' in tmdl_text
