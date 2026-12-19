"""Unit tests for Phase 3 specs, LLM clients, BaseAgent retry loop, and sanity layer."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from pydantic import BaseModel

from csv_to_pbip.agents.analysis_agent import AnalysisAgent, apply_sanity_layer
from csv_to_pbip.agents.base import BaseAgent
from csv_to_pbip.agents.llm_client import GeminiClient, LLMResponse, MockClient
from csv_to_pbip.specs.analysis import AnalysisSpec, ColumnAnalysis
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec


class _DummySpec(BaseModel):
    value: int


class _DummyAgent(BaseAgent[_DummySpec]):
    agent_name = "dummy"
    prompt_file = "analysis_v1.md"
    response_model = _DummySpec


def test_base_agent_repair_loop_succeeds_on_retry() -> None:
    calls = 0

    def handler(_sys: str, _usr: str, _schema: type[BaseModel]) -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            return '{"value": "not_an_int"}'
        return '{"value": 42}'

    client = MockClient(handlers={"dummy": handler})
    agent = _DummyAgent(client=client, max_retries=3)
    res = agent.run_with_prompt("test")
    assert res.spec.value == 42
    assert res.attempts == 2


def test_base_agent_fails_after_max_retries() -> None:
    def handler(_sys: str, _usr: str, _schema: type[BaseModel]) -> str:
        return '{"wrong": true}'

    client = MockClient(handlers={"dummy": handler})
    agent = _DummyAgent(client=client, max_retries=3)
    with pytest.raises(ValueError, match="failed validation after 3 retries"):
        agent.run_with_prompt("test")


def test_sanity_layer_overrides_contradictions() -> None:
    profile = ProfileSpec(
        dataset_name="test",
        source_path="test.csv",
        row_count=100,
        column_count=4,
        columns=[
            ColumnProfile(
                name="mostly_null_id",
                original_name="mostly_null_id",
                inferred_type="int",
                polars_dtype="Int64",
                row_count=100,
                null_count=80,
                null_pct=80.0,
                distinct_count=20,
                cardinality_ratio=0.2,
            ),
            ColumnProfile(
                name="category_name",
                original_name="category_name",
                inferred_type="text",
                polars_dtype="Utf8",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=5,
                cardinality_ratio=0.05,
            ),
            ColumnProfile(
                name="const_col",
                original_name="const_col",
                inferred_type="int",
                polars_dtype="Int64",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=1,
                cardinality_ratio=0.01,
                quality_flags=["constant"],
            ),
            ColumnProfile(
                name="email",
                original_name="email",
                inferred_type="text",
                polars_dtype="Utf8",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=100,
                cardinality_ratio=1.0,
                is_pii=True,
                pii_reason="column_name:email",
                quality_flags=["pii_risk"],
            ),
        ],
    )
    bad_analysis = AnalysisSpec(
        dataset_name="test",
        domain="Test",
        grain="One row",
        columns=[
            ColumnAnalysis(name="mostly_null_id", role="key"),
            ColumnAnalysis(name="category_name", role="measure", additivity="additive"),
            ColumnAnalysis(name="const_col", role="measure", additivity="additive"),
            ColumnAnalysis(name="email", role="key"),
        ],
    )
    fixed = apply_sanity_layer(bad_analysis, profile)
    roles = {c.name: c.role for c in fixed.columns}
    assert roles["mostly_null_id"] == "attribute"
    assert roles["category_name"] == "dimension"
    assert roles["const_col"] == "ignore"
    assert roles["email"] == "ignore"
    assert len(fixed.sanity_overrides) == 4


def test_analysis_agent_mock_mode() -> None:
    profile = ProfileSpec(
        dataset_name="nyc_311",
        source_path="nyc_311.parquet",
        row_count=1000,
        column_count=3,
        columns=[
            ColumnProfile(
                name="unique_key",
                original_name="unique_key",
                inferred_type="int",
                polars_dtype="Int64",
                row_count=1000,
                null_count=0,
                null_pct=0.0,
                distinct_count=1000,
                cardinality_ratio=1.0,
                is_pk_candidate=True,
                pattern_flags=["id"],
            ),
            ColumnProfile(
                name="created_date",
                original_name="created_date",
                inferred_type="datetime",
                polars_dtype="Datetime",
                row_count=1000,
                null_count=0,
                null_pct=0.0,
                distinct_count=900,
                cardinality_ratio=0.9,
            ),
            ColumnProfile(
                name="borough",
                original_name="borough",
                inferred_type="geo",
                polars_dtype="Utf8",
                row_count=1000,
                null_count=5,
                null_pct=0.5,
                distinct_count=5,
                cardinality_ratio=0.005,
            ),
        ],
    )
    agent = AnalysisAgent(client=MockClient())
    res = agent.run(profile)
    assert res.spec.dataset_name == "nyc_311"
    assert res.spec.primary_date_column == "created_date"
    assert res.attempts == 1


def test_gemini_client_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        GeminiClient()


def test_gemini_client_structured_output_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-test-dummy")
    fake_payload = {
        "candidates": [{"content": {"parts": [{"text": '{"value": 7}'}]}}],
        "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 20},
    }
    with patch("csv_to_pbip.agents.llm_client.httpx.Client.post") as mock_post:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = fake_payload
        mock_post.return_value = mock_response

        client = GeminiClient()
        resp: LLMResponse = client.complete("sys", "usr", _DummySpec)
        assert json.loads(resp.content) == {"value": 7}
        assert resp.input_tokens == 100
        assert resp.output_tokens == 20
        assert resp.cost_usd > 0
        mock_response.raise_for_status.assert_called_once()


def test_gemini_client_retries_transient_503(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-test-dummy")
    retry_resp = MagicMock(status_code=503)
    ok_resp = MagicMock(status_code=200)
    ok_resp.json.return_value = {
        "candidates": [{"content": {"parts": [{"text": '{"value": 42}'}]}}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
    }
    with (
        patch("csv_to_pbip.agents.llm_client.httpx.Client.post", side_effect=[retry_resp, ok_resp]),
        patch("csv_to_pbip.agents.llm_client.time.sleep") as mock_sleep,
    ):
        client = GeminiClient()
        resp = client.complete("sys", "usr", _DummySpec)
        assert json.loads(resp.content) == {"value": 42}
        mock_sleep.assert_called_once_with(1.0)


def test_gemini_client_retries_read_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    monkeypatch.setenv("GEMINI_API_KEY", "AIza-test-dummy")
    ok_resp = MagicMock(status_code=200)
    ok_resp.json.return_value = {
        "candidates": [{"content": {"parts": [{"text": '{"value": 11}'}]}}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
    }
    with (
        patch(
            "csv_to_pbip.agents.llm_client.httpx.Client.post",
            side_effect=[httpx.ReadTimeout("timed out"), ok_resp],
        ),
        patch("csv_to_pbip.agents.llm_client.time.sleep") as mock_sleep,
    ):
        client = GeminiClient()
        resp = client.complete("sys", "usr", _DummySpec)
        assert json.loads(resp.content) == {"value": 11}
        mock_sleep.assert_called_once_with(1.0)


def test_mock_client_fixture_lookup(tmp_path: Path) -> None:
    from csv_to_pbip.agents.llm_client import compute_prompt_hash

    h = compute_prompt_hash("sys", "usr")
    (tmp_path / f"{h}.json").write_text('{"value": 99}', encoding="utf-8")
    client = MockClient(fixtures_dir=tmp_path)
    resp = client.complete("sys", "usr", _DummySpec)
    assert resp.cached is True
    assert json.loads(resp.content) == {"value": 99}


def test_measure_definition_validates_pattern_required_fields() -> None:
    from pydantic import ValidationError

    from csv_to_pbip.specs.measures import MeasureDefinitionSpec

    with pytest.raises(ValidationError, match="category_table"):
        MeasureDefinitionSpec(
            name="Share of Total",
            pattern="pct_of_total",
            numerator_measure="Total Revenue",
            dimension_column="Category",
        )

    valid = MeasureDefinitionSpec(
        name="Share of Total",
        pattern="pct_of_total",
        numerator_measure="Total Revenue",
        category_table="Dim Category",
        dimension_column="Category",
    )
    assert valid.category_table == "Dim Category"


def test_validate_report_bindings_catches_missing_measure_and_column() -> None:
    from csv_to_pbip.specs.measures import MeasureDefinitionSpec, MeasureSetSpec
    from csv_to_pbip.specs.model import ColumnSpec, ModelSpec, TableSpec
    from csv_to_pbip.specs.report import (
        FieldBinding,
        GridPosition,
        PageSpec,
        ReportSpec,
        VisualSpec,
    )
    from csv_to_pbip.validators.layout_check import validate_report_bindings

    model = ModelSpec(
        model_name="Test",
        source_path_default="data/test.parquet",
        tables=[
            TableSpec(
                name="Fact Sales",
                table_kind="fact",
                columns=[ColumnSpec(name="Revenue", source_column="revenue", data_type="double")],
            )
        ],
    )
    measures = MeasureSetSpec(
        measures=[
            MeasureDefinitionSpec(
                name="Row Count",
                pattern="row_count",
                base_table="Fact Sales",
            )
        ]
    )
    bad_report = ReportSpec(
        report_name="Test",
        pages=[
            PageSpec(
                id="Overview",
                display_name="Overview",
                visuals=[
                    VisualSpec(
                        id="card_1",
                        title="Total",
                        visual_type="card",
                        grid=GridPosition(col=0, row=0, col_span=4, row_span=2),
                        bindings=[
                            FieldBinding(
                                role="Values",
                                entity="_Measures",
                                property="Missing Measure",
                                is_measure=True,
                            ),
                            FieldBinding(
                                role="Category",
                                entity="Fact Sales",
                                property="Missing Col",
                                is_measure=False,
                            ),
                        ],
                    )
                ],
            )
        ],
    )
    res = validate_report_bindings(bad_report, model, measures)
    assert res.passed is False
    assert len(res.errors) == 2
    assert "Missing Measure" in res.errors[0]
    assert "Missing Col" in res.errors[1]


def test_table_spec_rejects_multiple_is_key_columns() -> None:
    from pydantic import ValidationError

    from csv_to_pbip.specs.model import ColumnSpec, TableSpec

    with pytest.raises(ValidationError, match="at most 1 key column"):
        TableSpec(
            name="Fact Sales",
            table_kind="fact",
            columns=[
                ColumnSpec(name="GeoKey", source_column="geo", data_type="string", is_key=True),
                ColumnSpec(name="ProdKey", source_column="prod", data_type="string", is_key=True),
            ],
        )


def test_pbir_normalize_role() -> None:
    from csv_to_pbip.compilers.pbir_writer import _normalize_role

    assert _normalize_role("lineChart", "category") == "Category"
    assert _normalize_role("lineChart", "y") == "Y"
    assert _normalize_role("tableEx", "row") == "Values"
    assert _normalize_role("tableEx", "value") == "Values"
    assert _normalize_role("slicer", "value") == "Values"
    assert _normalize_role("card", "value") == "Values"


def test_table_spec_rejects_duplicate_source_column() -> None:
    from pydantic import ValidationError

    from csv_to_pbip.specs.model import ColumnSpec, TableSpec

    with pytest.raises(ValidationError, match="unique source_column"):
        TableSpec(
            name="Dim Geography",
            table_kind="dimension",
            columns=[
                ColumnSpec(
                    name="RegionKey", source_column="region", data_type="string", is_key=True
                ),
                ColumnSpec(name="Region", source_column="region", data_type="string"),
            ],
        )


def test_normalize_model_spec_fixes_dim_date_and_measures() -> None:
    from csv_to_pbip.agents.model_agent import normalize_model_spec
    from csv_to_pbip.specs.model import ColumnSpec, ModelSpec, RelationshipSpec, TableSpec

    raw = ModelSpec(
        model_name="Healthcare",
        source_path_default="data/healthcare.csv",
        tables=[
            TableSpec(
                name="Fact Visits",
                table_kind="fact",
                columns=[
                    ColumnSpec(name="visit_date", source_column="visit_date", data_type="dateTime")
                ],
            ),
            TableSpec(
                name="Calendar",
                table_kind="date",
                columns=[
                    ColumnSpec(
                        name="VisitDate",
                        source_column="VisitDate",
                        data_type="dateTime",
                        is_key=True,
                    )
                ],
            ),
        ],
        relationships=[
            RelationshipSpec(
                name="Visits_to_Calendar",
                from_table="Fact Visits",
                from_column="visit_date",
                to_table="Calendar",
                to_column="VisitDate",
            )
        ],
    )
    fixed = normalize_model_spec(raw)
    table_names = {t.name for t in fixed.tables}
    assert "Dim Date" in table_names
    assert "_Measures" in table_names
    dim_date = next(t for t in fixed.tables if t.name == "Dim Date")
    assert any(c.name == "Date" for c in dim_date.columns)
    assert fixed.relationships[0].to_table == "Dim Date"
    assert fixed.relationships[0].to_column == "Date"


def test_normalize_model_spec_backfills_missing_fk_column() -> None:
    from csv_to_pbip.agents.model_agent import normalize_model_spec
    from csv_to_pbip.specs.model import ColumnSpec, ModelSpec, RelationshipSpec, TableSpec

    raw = ModelSpec(
        model_name="Healthcare",
        source_path_default="data/healthcare.csv",
        tables=[
            TableSpec(
                name="Fact Visits",
                table_kind="fact",
                source_columns=["visit_id"],
                columns=[
                    ColumnSpec(
                        name="Visit ID", source_column="visit_id", data_type="int64", is_key=True
                    )
                ],
            ),
            TableSpec(
                name="Dim Branch",
                table_kind="dimension",
                source_columns=["branch"],
                columns=[
                    ColumnSpec(
                        name="Branch", source_column="branch", data_type="string", is_key=True
                    )
                ],
            ),
        ],
        relationships=[
            RelationshipSpec(
                name="Visits_to_Branch",
                from_table="Fact Visits",
                from_column="Branch",
                to_table="Dim Branch",
                to_column="Branch",
            )
        ],
    )
    fixed = normalize_model_spec(raw)
    fact = next(t for t in fixed.tables if t.name == "Fact Visits")
    assert "Branch" in {c.name for c in fact.columns}
    assert "branch" in fact.source_columns


def test_normalize_measure_columns_resolves_source_column() -> None:
    from csv_to_pbip.agents.dax_agent import normalize_measure_columns
    from csv_to_pbip.specs.measures import MeasureDefinitionSpec, MeasureSetSpec
    from csv_to_pbip.specs.model import ColumnSpec, ModelSpec, TableSpec

    model = ModelSpec(
        model_name="HR",
        source_path_default="data/hr.csv",
        tables=[
            TableSpec(
                name="Fact Employees",
                table_kind="fact",
                columns=[
                    ColumnSpec(
                        name="Annual Salary", source_column="annual_salary", data_type="decimal"
                    )
                ],
            ),
            TableSpec(
                name="Dim Department",
                table_kind="dimension",
                columns=[
                    ColumnSpec(
                        name="Department",
                        source_column="department",
                        data_type="string",
                        is_key=True,
                    )
                ],
            ),
        ],
    )
    mset = MeasureSetSpec(
        measures=[
            MeasureDefinitionSpec(
                name="Total Salary",
                pattern="sum",
                base_table="Fact Employees",
                column="annual_salary",
            ),
            MeasureDefinitionSpec(
                name="Salary % of Dept",
                pattern="pct_of_total",
                numerator_measure="Total Salary",
                category_table="Dim Department",
                dimension_column="department",
            ),
        ]
    )
    fixed = normalize_measure_columns(mset, model)
    assert fixed.measures[0].column == "Annual Salary"
    assert fixed.measures[1].dimension_column == "Department"


def test_gemini_client_strips_models_prefix_and_skips_thought_parts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-test-dummy")
    monkeypatch.setenv("GEMINI_MODEL", "models/gemini-2.5-flash")
    fake_payload = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {"thought": True, "text": "thinking..."},
                        {"text": '{"value": 123}'},
                    ]
                }
            }
        ],
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 3},
    }
    with patch("csv_to_pbip.agents.llm_client.httpx.Client.post") as mock_post:
        mock_response = MagicMock(status_code=200)
        mock_response.json.return_value = fake_payload
        mock_post.return_value = mock_response
        client = GeminiClient()
        assert client.model == "gemini-2.5-flash"
        resp = client.complete("sys", "usr", _DummySpec)
        assert json.loads(resp.content) == {"value": 123}


def test_normalize_model_spec_handles_measures_rename_date_fk_and_active_rels() -> None:
    from csv_to_pbip.agents.model_agent import normalize_model_spec
    from csv_to_pbip.specs.model import ColumnSpec, ModelSpec, RelationshipSpec, TableSpec

    raw = ModelSpec(
        model_name="Test",
        source_path_default="data/test.csv",
        tables=[
            TableSpec(
                name="Fact Orders",
                table_kind="fact",
                source_columns=["order_date", "ship_date", "region"],
                columns=[
                    ColumnSpec(name="Order Date", source_column="order_date", data_type="dateTime"),
                    ColumnSpec(name="Ship Date", source_column="ship_date", data_type="dateTime"),
                    ColumnSpec(name="RegionCode", source_column="region", data_type="string"),
                ],
            ),
            TableSpec(
                name="Dim Region",
                table_kind="dimension",
                source_columns=["region"],
                columns=[
                    ColumnSpec(
                        name="Region", source_column="region", data_type="string", is_key=True
                    )
                ],
            ),
            TableSpec(name="Measures", table_kind="measures"),
        ],
        relationships=[
            RelationshipSpec(
                name="rel_order_date",
                from_table="Fact Orders",
                from_column="MissingDate",
                to_table="Dim Date",
                to_column="Date",
                is_active=True,
            ),
            RelationshipSpec(
                name="rel_ship_date",
                from_table="Fact Orders",
                from_column="Ship Date",
                to_table="Dim Date",
                to_column="Date",
                is_active=True,
            ),
            RelationshipSpec(
                name="rel_region",
                from_table="Fact Orders",
                from_column="Region",
                to_table="Dim Region",
                to_column="Region",
                is_active=True,
            ),
        ],
    )
    fixed = normalize_model_spec(raw)
    assert any(t.name == "_Measures" for t in fixed.tables)
    assert not any(t.name == "Measures" for t in fixed.tables)
    fact = next(t for t in fixed.tables if t.name == "Fact Orders")
    assert "Date" not in {c.source_column for c in fact.columns}
    date_rels = [r for r in fixed.relationships if r.to_table == "Dim Date"]
    assert len(date_rels) == 2
    assert date_rels[0].from_column == "Order Date"
    assert sum(1 for r in date_rels if r.is_active) == 1
    reg_rel = next(r for r in fixed.relationships if r.name == "rel_region")
    assert reg_rel.from_column == "RegionCode"


def test_normalize_measure_columns_table_case_and_date_col() -> None:
    from csv_to_pbip.agents.dax_agent import normalize_measure_columns
    from csv_to_pbip.specs.measures import MeasureDefinitionSpec, MeasureSetSpec
    from csv_to_pbip.specs.model import ColumnSpec, ModelSpec, TableSpec

    model = ModelSpec(
        model_name="Test",
        source_path_default="data.csv",
        tables=[
            TableSpec(
                name="Fact Sales",
                table_kind="fact",
                columns=[ColumnSpec(name="Revenue", source_column="revenue", data_type="double")],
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
        ],
    )
    mset = MeasureSetSpec(
        measures=[
            MeasureDefinitionSpec(
                name="Total Revenue",
                pattern="sum",
                base_table="fact sales",
                column="revenue",
            ),
            MeasureDefinitionSpec(
                name="Revenue YTD",
                pattern="ytd",
                numerator_measure="Total Revenue",
                date_column="order_date",
            ),
        ]
    )
    fixed = normalize_measure_columns(mset, model)
    assert fixed.measures[0].base_table == "Fact Sales"
    assert fixed.measures[0].column == "Revenue"
    assert fixed.measures[1].date_column == "Date"
