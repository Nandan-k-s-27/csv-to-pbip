"""Unit and Hypothesis property tests for ingestion, PII masking, profiling, and cleaning."""

from __future__ import annotations

from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path

import polars as pl
from hypothesis import given
from hypothesis import strategies as st

from csv_to_pbip.ingest.cleaner import clean_dataframe, normalize_column_name, write_cleaned_outputs
from csv_to_pbip.ingest.loaders import load_dataset
from csv_to_pbip.ingest.pii import detect_pii
from csv_to_pbip.ingest.profiler import infer_column_type, profile_dataframe


def test_load_csv_semicolon_and_cp1252(tmp_path: Path) -> None:
    p = tmp_path / "sample.csv"
    p.write_text("id;name;amount\n1;Café;12.5\n2;Tea;5.0\n", encoding="cp1252")
    df, meta = load_dataset(p)
    assert meta["encoding"] == "cp1252"
    assert meta["delimiter"] == ";"
    assert df.height == 2
    assert df.columns == ["id", "name", "amount"]
    assert df.get_column("name")[0] == "Café"


def test_load_csv_utf8_bom_and_decimal_profiler(tmp_path: Path) -> None:
    p = tmp_path / "bom.csv"
    p.write_bytes("\ufefforder_id,label\n1,alpha\n2,beta\n".encode())
    df_bom, meta = load_dataset(p)
    assert meta["encoding"] == "utf-8-sig"
    assert df_bom.columns == ["order_id", "label"]

    df_dec = pl.DataFrame(
        {
            "price": pl.Series([Decimal("10.50"), Decimal("20.00")], dtype=pl.Decimal(10, 2)),
            "empty_a": pl.Series([None, None], dtype=pl.Utf8),
            "empty_b": pl.Series([None, None], dtype=pl.Utf8),
        }
    )
    prof = profile_dataframe(df_dec, "dec_test", "dec.parquet")
    price_col = next(c for c in prof.columns if c.name == "price")
    assert price_col.mean == 15.25
    assert ("empty_a", "empty_b") not in prof.near_duplicate_pairs


def test_pii_detection_and_masking() -> None:
    is_pii_email, reason = detect_pii("customer_email", ["a@example.com", "b@test.org"])
    assert is_pii_email is True
    assert reason is not None

    df = pl.DataFrame(
        {
            "order_id": [1, 2],
            "customer_email": ["alice@example.com", "bob@example.com"],
            "amount": [10.0, 20.0],
        }
    )
    prof = profile_dataframe(df, "orders", "orders.csv", include_sample_rows=True)
    assert "customer_email" in prof.pii_masked_columns
    assert all(r["customer_email"] == "***MASKED***" for r in prof.sample_rows)
    email_col = next(c for c in prof.columns if c.name == "customer_email")
    assert email_col.top_values == []

    prof_no_sample = profile_dataframe(df, "orders", "orders.csv", include_sample_rows=False)
    assert prof_no_sample.sample_rows == []
    assert prof_no_sample.sample_rows_included is False


def test_cleaner_normalizes_and_parses_dates(tmp_path: Path) -> None:
    df = pl.DataFrame(
        {
            " Order ID ": [1, 2],
            "Created Date": ["2026-01-01", "2026-01-02"],
            "City ": [" New York ", " Boston "],
            "Empty Col": [None, None],
        }
    )
    prof = profile_dataframe(df, "test", "test.csv")
    cleaned, log = clean_dataframe(df, prof)
    assert "order_id" in cleaned.columns
    assert "created_date" in cleaned.columns
    assert "empty_col" not in cleaned.columns
    assert cleaned.get_column("created_date").dtype == pl.Date
    assert cleaned.get_column("city").to_list() == ["New York", "Boston"]
    assert log["dropped_all_null_columns"] == ["empty_col"]

    pq_path = tmp_path / "cleaned.parquet"
    log_path = tmp_path / "cleaning_log.json"
    write_cleaned_outputs(cleaned, log, pq_path, log_path)
    assert pq_path.is_file()
    assert log_path.is_file()


def test_normalize_column_name() -> None:
    assert normalize_column_name("  Total Amount ($) ") == "total_amount"


@given(st.lists(st.integers(min_value=-10_000, max_value=10_000), min_size=1, max_size=30))
def test_hypothesis_infer_int_strings(vals: list[int]) -> None:
    samples = [str(v) for v in vals]
    inferred, _ = infer_column_type("metric_count", pl.Utf8(), samples)
    assert inferred == "int"


@given(
    st.lists(
        st.floats(min_value=-1e5, max_value=1e5, allow_nan=False, allow_infinity=False),
        min_size=1,
        max_size=30,
    )
)
def test_hypothesis_infer_decimal_polars(vals: list[float]) -> None:
    inferred, _ = infer_column_type(
        "amount", pl.Float64(), [str(v) for v in vals], min(vals), max(vals)
    )
    assert inferred == "decimal"


@given(st.lists(st.integers(min_value=0, max_value=3650), min_size=3, max_size=20))
def test_hypothesis_infer_dates(offsets: list[int]) -> None:
    base = date(2020, 1, 1)
    samples = [(base + timedelta(days=d)).strftime("%Y-%m-%d") for d in offsets]
    inferred, fmt = infer_column_type("order_date", pl.Utf8(), samples)
    assert inferred == "date"
    assert fmt == "%Y-%m-%d"
