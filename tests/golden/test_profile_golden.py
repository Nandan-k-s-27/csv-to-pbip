"""Golden snapshot tests for deterministic dataset profiling."""

from __future__ import annotations

import polars as pl
from syrupy.assertion import SnapshotAssertion

from csv_to_pbip.ingest.profiler import profile_dataframe


def test_profile_golden_snapshot(snapshot: SnapshotAssertion) -> None:
    df = pl.DataFrame(
        {
            "order_id": [101, 102, 103, 104],
            "order_date": ["2026-01-01", "2026-01-02", "2026-01-03", "2026-01-04"],
            "borough": ["MANHATTAN", "BROOKLYN", "MANHATTAN", "QUEENS"],
            "amount": [25.5, 40.0, 15.25, 80.0],
            "is_closed": [True, True, False, True],
        }
    )
    prof = profile_dataframe(df, dataset_name="golden_sample", source_path="sample.csv")
    assert prof.model_dump() == snapshot
