"""Golden snapshot tests for compiled TMDL output."""

from __future__ import annotations

from pathlib import Path

from syrupy.assertion import SnapshotAssertion

from csv_to_pbip.agents.analysis_agent import AnalysisAgent
from csv_to_pbip.agents.llm_client import MockClient
from csv_to_pbip.agents.model_agent import ModelAgent
from csv_to_pbip.compilers.tmdl_writer import compile_semantic_model
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec


def test_tmdl_golden_snapshot(tmp_path: Path, snapshot: SnapshotAssertion) -> None:
    prof = ProfileSpec(
        dataset_name="sales",
        source_path="data/cleaned.parquet",
        row_count=100,
        column_count=4,
        columns=[
            ColumnProfile(
                name="order_id",
                original_name="order_id",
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
                name="order_date",
                original_name="order_date",
                inferred_type="date",
                polars_dtype="Date",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=30,
                cardinality_ratio=0.3,
            ),
            ColumnProfile(
                name="region",
                original_name="region",
                inferred_type="text",
                polars_dtype="Utf8",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=4,
                cardinality_ratio=0.04,
            ),
            ColumnProfile(
                name="revenue",
                original_name="revenue",
                inferred_type="decimal",
                polars_dtype="Float64",
                row_count=100,
                null_count=0,
                null_pct=0.0,
                distinct_count=95,
                cardinality_ratio=0.95,
            ),
        ],
    )
    client = MockClient()
    analysis = AnalysisAgent(client).run(prof).spec
    model = ModelAgent(client).run(analysis, prof).spec

    sm_dir = tmp_path / "Sales.SemanticModel"
    compile_semantic_model(model, sm_dir)

    defn = sm_dir / "definition"
    snapshot_data = {
        "model.tmdl": (defn / "model.tmdl").read_text(encoding="utf-8"),
        "relationships.tmdl": (defn / "relationships.tmdl").read_text(encoding="utf-8"),
        "Dim Date.tmdl": (defn / "tables" / "Dim Date.tmdl").read_text(encoding="utf-8"),
    }
    assert snapshot_data == snapshot
