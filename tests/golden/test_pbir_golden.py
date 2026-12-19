"""Golden snapshot tests for compiled PBIR report files."""

from __future__ import annotations

from pathlib import Path

from syrupy.assertion import SnapshotAssertion

from csv_to_pbip.agents import AnalysisAgent, DaxAgent, MockClient, ModelAgent, ReportAgent
from csv_to_pbip.compilers import compile_pbir_report, write_pbip_file
from csv_to_pbip.specs.profile import ColumnProfile, ProfileSpec


def test_pbir_golden_snapshot(tmp_path: Path, snapshot: SnapshotAssertion) -> None:
    prof = ProfileSpec(
        dataset_name="sales",
        source_path="cleaned.parquet",
        row_count=50,
        column_count=3,
        columns=[
            ColumnProfile(
                name="order_id",
                original_name="order_id",
                inferred_type="int",
                polars_dtype="Int64",
                row_count=50,
                null_count=0,
                null_pct=0.0,
                distinct_count=50,
                cardinality_ratio=1.0,
                is_pk_candidate=True,
            ),
            ColumnProfile(
                name="order_date",
                original_name="order_date",
                inferred_type="date",
                polars_dtype="Date",
                row_count=50,
                null_count=0,
                null_pct=0.0,
                distinct_count=20,
                cardinality_ratio=0.4,
            ),
            ColumnProfile(
                name="revenue",
                original_name="revenue",
                inferred_type="decimal",
                polars_dtype="Float64",
                row_count=50,
                null_count=0,
                null_pct=0.0,
                distinct_count=45,
                cardinality_ratio=0.9,
            ),
        ],
    )
    client = MockClient()
    analysis = AnalysisAgent(client).run(prof).spec
    model = ModelAgent(client).run(analysis, prof).spec
    mset = DaxAgent(client).run(analysis, model).spec
    report = ReportAgent(client).run(analysis, model, mset).spec

    pbip_dir = tmp_path / "Sales"
    compile_pbir_report(report, pbip_dir / "Sales.Report", "Sales.SemanticModel")
    write_pbip_file(pbip_dir, "Sales", "Sales.Report")

    r_dir = pbip_dir / "Sales.Report"
    snapshot_data = {
        "Sales.pbip": (pbip_dir / "Sales.pbip").read_text(encoding="utf-8"),
        "definition.pbir": (r_dir / "definition.pbir").read_text(encoding="utf-8"),
        "pages.json": (r_dir / "definition" / "pages" / "pages.json").read_text(encoding="utf-8"),
        "overview_card_1": (
            r_dir / "definition" / "pages" / "Overview" / "visuals" / "ov_card_1" / "visual.json"
        ).read_text(encoding="utf-8"),
    }
    assert snapshot_data == snapshot
