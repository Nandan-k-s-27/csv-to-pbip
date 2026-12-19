"""Unit tests for DAX pattern library, DaxAgent, and DAX linter."""

from __future__ import annotations

import pytest

from csv_to_pbip.agents import AnalysisAgent, DaxAgent, MockClient, ModelAgent
from csv_to_pbip.dax_patterns import compile_measure, compile_measure_set
from csv_to_pbip.specs.measures import MeasureDefinitionSpec, MeasureSetSpec
from csv_to_pbip.specs.model import ColumnSpec, ModelSpec, TableSpec
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec
from csv_to_pbip.validators import lint_compiled_measures


def _mini_model() -> ModelSpec:
    return ModelSpec(
        model_name="Test",
        source_path_default="data.parquet",
        tables=[
            TableSpec(
                name="Fact Sales",
                table_kind="fact",
                columns=[
                    ColumnSpec(
                        name="OrderId", source_column="order_id", data_type="int64", is_key=True
                    ),
                    ColumnSpec(
                        name="Revenue",
                        source_column="revenue",
                        data_type="double",
                        summarize_by="sum",
                    ),
                    ColumnSpec(
                        name="Created Date", source_column="created_date", data_type="dateTime"
                    ),
                    ColumnSpec(
                        name="Closed Date", source_column="closed_date", data_type="dateTime"
                    ),
                ],
            ),
            TableSpec(
                name="Dim Region",
                table_kind="dimension",
                columns=[
                    ColumnSpec(
                        name="Region", source_column="region", data_type="string", is_key=True
                    )
                ],
            ),
            TableSpec(
                name="Dim Date",
                table_kind="date",
                is_date_table=True,
                date_column="Date",
                columns=[
                    ColumnSpec(name="Date", source_column="Date", data_type="dateTime", is_key=True)
                ],
            ),
            TableSpec(name="_Measures", table_kind="measures"),
        ],
    )


def test_all_dax_patterns_compile_and_lint() -> None:
    model = _mini_model()
    specs = [
        MeasureDefinitionSpec(name="Total Rows", pattern="row_count", base_table="Fact Sales"),
        MeasureDefinitionSpec(
            name="Total Revenue", pattern="sum", base_table="Fact Sales", column="Revenue"
        ),
        MeasureDefinitionSpec(
            name="Avg Revenue", pattern="average", base_table="Fact Sales", column="Revenue"
        ),
        MeasureDefinitionSpec(
            name="Min Revenue", pattern="min", base_table="Fact Sales", column="Revenue"
        ),
        MeasureDefinitionSpec(
            name="Max Revenue", pattern="max", base_table="Fact Sales", column="Revenue"
        ),
        MeasureDefinitionSpec(
            name="Distinct Orders",
            pattern="distinct_count",
            base_table="Fact Sales",
            column="OrderId",
        ),
        MeasureDefinitionSpec(name="Rev MTD", pattern="mtd", numerator_measure="Total Revenue"),
        MeasureDefinitionSpec(name="Rev QTD", pattern="qtd", numerator_measure="Total Revenue"),
        MeasureDefinitionSpec(name="Rev YTD", pattern="ytd", numerator_measure="Total Revenue"),
        MeasureDefinitionSpec(
            name="Rev PY", pattern="prior_year", numerator_measure="Total Revenue"
        ),
        MeasureDefinitionSpec(
            name="Rev YoY %", pattern="yoy_pct", numerator_measure="Total Revenue"
        ),
        MeasureDefinitionSpec(
            name="Rev R12M", pattern="rolling_12m", numerator_measure="Total Revenue"
        ),
        MeasureDefinitionSpec(
            name="Rev per Order",
            pattern="ratio",
            numerator_measure="Total Revenue",
            denominator_measure="Distinct Orders",
        ),
        MeasureDefinitionSpec(
            name="Rev % Total",
            pattern="pct_of_total",
            numerator_measure="Total Revenue",
            category_table="Dim Region",
            dimension_column="Region",
        ),
        MeasureDefinitionSpec(
            name="Region Rank",
            pattern="rank_top_n",
            numerator_measure="Total Revenue",
            category_table="Dim Region",
            dimension_column="Region",
        ),
        MeasureDefinitionSpec(
            name="Avg Resolution",
            pattern="avg_duration_hours",
            base_table="Fact Sales",
            start_date_column="Created Date",
            end_date_column="Closed Date",
        ),
        MeasureDefinitionSpec(
            name="SLA %",
            pattern="sla_pct",
            base_table="Fact Sales",
            start_date_column="Created Date",
            end_date_column="Closed Date",
            sla_hours=48.0,
        ),
    ]
    compiled = compile_measure_set(measure_set=MeasureSetSpec(measures=specs))
    res = lint_compiled_measures(compiled, model)
    assert res.passed, res.errors
    assert res.passed_measures == len(specs)


def test_dax_linter_catches_raw_division_and_bad_refs() -> None:
    model = _mini_model()
    bad = [
        (
            MeasureDefinitionSpec(name="Bad Div", pattern="custom_dax", custom_expression="1 / 2"),
            "1 / 2",
        ),
        (
            MeasureDefinitionSpec(
                name="Bad Ref", pattern="sum", base_table="MissingTable", column="X"
            ),
            "SUM(MissingTable[X])",
        ),
        (
            MeasureDefinitionSpec(
                name="Bad Parens",
                pattern="custom_dax",
                custom_expression="SUM('Fact Sales'[Revenue]",
            ),
            "SUM('Fact Sales'[Revenue]",
        ),
    ]
    res = lint_compiled_measures(bad, model, allow_custom_dax=False)
    assert not res.passed
    assert any("raw '/' operator" in e for e in res.errors)
    assert any("unknown table" in e for e in res.errors)
    assert any("unbalanced" in e for e in res.errors)
    assert any("custom_dax is not allowed" in e for e in res.errors)


def test_custom_dax_requires_flag() -> None:
    spec = MeasureDefinitionSpec(name="C", pattern="custom_dax", custom_expression="1 + 1")
    with pytest.raises(ValueError, match="allow_custom_dax=True"):
        compile_measure(spec, allow_custom_dax=False)
    assert compile_measure(spec, allow_custom_dax=True) == "1 + 1"


def test_dax_agent_end_to_end_mock() -> None:
    prof = ProfileSpec(
        dataset_name="nyc_311",
        source_path="cleaned.parquet",
        row_count=200,
        column_count=4,
        columns=[
            ColumnProfile(
                name="unique_key",
                original_name="unique_key",
                inferred_type="int",
                polars_dtype="Int64",
                row_count=200,
                null_count=0,
                null_pct=0.0,
                distinct_count=200,
                cardinality_ratio=1.0,
                is_pk_candidate=True,
            ),
            ColumnProfile(
                name="created_date",
                original_name="created_date",
                inferred_type="datetime",
                polars_dtype="Datetime",
                row_count=200,
                null_count=0,
                null_pct=0.0,
                distinct_count=180,
                cardinality_ratio=0.9,
            ),
            ColumnProfile(
                name="closed_date",
                original_name="closed_date",
                inferred_type="datetime",
                polars_dtype="Datetime",
                row_count=200,
                null_count=10,
                null_pct=5.0,
                distinct_count=170,
                cardinality_ratio=0.85,
            ),
            ColumnProfile(
                name="borough",
                original_name="borough",
                inferred_type="geo",
                polars_dtype="Utf8",
                row_count=200,
                null_count=0,
                null_pct=0.0,
                distinct_count=5,
                cardinality_ratio=0.025,
            ),
        ],
    )
    client = MockClient()
    analysis = AnalysisAgent(client).run(prof).spec
    model = ModelAgent(client).run(analysis, prof).spec
    mset = DaxAgent(client).run(analysis, model).spec
    compiled = compile_measure_set(mset)
    lint_res = lint_compiled_measures(compiled, model)
    assert lint_res.passed, lint_res.errors
    names = {m.name for m, _ in compiled}
    assert "Total Records" in names
    assert "Avg Resolution Hours" in names
    assert "% Closed Within 48h SLA" in names


def test_time_intel_patterns_use_valid_datesbetween_and_guard_blank() -> None:
    py = compile_measure(
        MeasureDefinitionSpec(
            name="Rev PY", pattern="prior_year", numerator_measure="Total Revenue"
        )
    )
    yoy = compile_measure(
        MeasureDefinitionSpec(
            name="Rev YoY %", pattern="yoy_pct", numerator_measure="Total Revenue"
        )
    )
    r12 = compile_measure(
        MeasureDefinitionSpec(
            name="Rev R12M", pattern="rolling_12m", numerator_measure="Total Revenue"
        )
    )
    assert "TOTALYTD([Total Revenue], SAMEPERIODLASTYEAR" not in py
    assert "TOTALYTD([Total Revenue], SAMEPERIODLASTYEAR" not in yoy
    assert "DATESBETWEEN" in py
    assert "ISBLANK(_LatestDate)" in py
    assert "DATESBETWEEN" in yoy
    assert "ISBLANK(_LatestDate)" in yoy
    assert "ISFILTERED('Dim Date')" in r12


def test_dax_linter_detects_cycles_and_ignores_string_literals() -> None:
    model = _mini_model()
    ok = [
        (
            MeasureDefinitionSpec(
                name="Label", pattern="custom_dax", custom_expression='"[NotAMeasure]"'
            ),
            '"[NotAMeasure]"',
        )
    ]
    assert lint_compiled_measures(ok, model, allow_custom_dax=True).passed

    cyclic = [
        (
            MeasureDefinitionSpec(
                name="M1", pattern="ratio", numerator_measure="M2", denominator_measure="M2"
            ),
            "DIVIDE([M2], [M2], 0)",
        ),
        (
            MeasureDefinitionSpec(
                name="M2", pattern="ratio", numerator_measure="M1", denominator_measure="M1"
            ),
            "DIVIDE([M1], [M1], 0)",
        ),
    ]
    res = lint_compiled_measures(cyclic, model)
    assert not res.passed
    assert any("circular measure dependency" in e for e in res.errors)
