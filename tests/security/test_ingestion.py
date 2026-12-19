"""Tests for governed CSV, TSV, and Parquet ingestion, integrity, malformed inputs, and chunking."""

from __future__ import annotations

from pathlib import Path

import polars as pl
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from csv_to_pbip.ingestion import (
    detect_and_validate_format,
    open_governed_source,
    verify_file_integrity,
)
from csv_to_pbip.profiling import detect_schema_drift, profile_batches


def test_csv_tsv_parquet_chunked_and_batched_ingestion(tmp_path: Path) -> None:
    csv_path = tmp_path / "clients.csv"
    csv_path.write_text(
        "city,revenue,email\n"
        "Pune,100.5,a@example.com\n"
        "Delhi,200.0,b@example.com\n"
        "Mumbai,300.0,c@example.com\n",
        encoding="utf-8",
    )
    h_csv = open_governed_source(csv_path, tenant_id="t1", chunk_rows=2, max_scan_rows=10)
    chunks = list(h_csv.iter_batches())
    assert len(chunks) == 2
    assert h_csv.scan_complete is True
    assert verify_file_integrity(csv_path, h_csv.integrity) is True
    prof = profile_batches(
        chunks,
        dataset_id=h_csv.integrity.dataset_id,
        file_format="csv",
        scan_complete=h_csv.scan_complete,
    )
    assert prof.scan_status == "FULLY_SCANNED"
    assert prof.row_count == 3
    assert "a@example.com" not in prof.model_dump_json()

    tsv_path = tmp_path / "clients.tsv"
    tsv_path.write_text("city\trevenue\tphone\nPune\t10\t9876543210\n", encoding="utf-8")
    h_tsv = open_governed_source(tsv_path, tenant_id="t1", chunk_rows=10)
    tsv_chunks = list(h_tsv.iter_batches())
    assert h_tsv.format_info.detected_format == "tsv"
    assert tsv_chunks[0].height == 1

    pq_path = tmp_path / "clients.parquet"
    df = pl.DataFrame({"city": ["Pune", "Goa", "Surat"], "revenue": [1.0, 2.0, 3.0]})
    pq.write_table(df.to_arrow(), pq_path)
    h_pq = open_governed_source(pq_path, tenant_id="t1", chunk_rows=2, max_scan_rows=10)
    pq_batches = list(h_pq.iter_batches())
    assert len(pq_batches) == 2
    assert h_pq.scan_complete is True
    assert h_pq.rows_scanned == 3


def test_large_file_partial_scan_marks_not_fully_scanned(tmp_path: Path) -> None:
    csv_path = tmp_path / "large.csv"
    lines = ["id,city,revenue\n"] + [f"{i},City{i % 5},{i * 1.5}\n" for i in range(120)]
    csv_path.write_text("".join(lines), encoding="utf-8")

    handle = open_governed_source(csv_path, tenant_id="t1", chunk_rows=20, max_scan_rows=50)
    chunks = list(handle.iter_batches())
    assert handle.scan_complete is False
    assert handle.rows_scanned == 50
    prof = profile_batches(
        chunks,
        dataset_id=handle.integrity.dataset_id,
        file_format="csv",
        scan_complete=handle.scan_complete,
    )
    assert prof.scan_status == "NOT_FULLY_SCANNED"

    # Parquet partial scan
    pq_path = tmp_path / "large.parquet"
    table = pa.table({"id": list(range(100)), "revenue": [float(i) for i in range(100)]})
    pq.write_table(table, pq_path)
    h_pq = open_governed_source(pq_path, tenant_id="t1", chunk_rows=20, max_scan_rows=45)
    _ = list(h_pq.iter_batches())
    assert h_pq.scan_complete is False
    assert h_pq.rows_scanned == 45


def test_malformed_spoofed_formula_and_script_detection(tmp_path: Path) -> None:
    # Parquet spoofed as .csv
    spoof = tmp_path / "fake.csv"
    pq.write_table(pa.table({"a": [1, 2]}), spoof)
    with pytest.raises(ValueError, match="spoofed"):
        detect_and_validate_format(spoof)

    # Corrupted parquet
    bad_pq = tmp_path / "bad.parquet"
    bad_pq.write_bytes(b"not a parquet file at all")
    with pytest.raises(ValueError, match="PAR1"):
        detect_and_validate_format(bad_pq)

    # Empty file
    empty = tmp_path / "empty.csv"
    empty.write_bytes(b"")
    with pytest.raises(ValueError, match="empty"):
        detect_and_validate_format(empty)

    # Duplicate headers, blank header, malformed row, formula injection & script detection
    messy = tmp_path / "messy.csv"
    messy.write_text(
        "city,city,,notes\n"
        'Pune,Pune,1,"=CMD|'
        " /C calc"
        '!A0"\n'
        "Goa,Goa\n"
        'Surat,Surat,3,"<script>alert(1)</script>"\n',
        encoding="utf-8",
    )
    h = open_governed_source(messy, tenant_id="t1")
    _ = list(h.iter_batches())
    assert h.schema_validation is not None
    assert h.schema_validation.valid is False
    assert "city" in h.schema_validation.duplicate_columns
    assert 2 in h.schema_validation.missing_column_indices
    assert h.malformed_rows == 1
    assert h.formula_cells_detected >= 1
    assert h.script_cells_detected >= 1

    # Tampered integrity check fails
    original = tmp_path / "orig.csv"
    original.write_text("a,b\n1,2\n", encoding="utf-8")
    rec = open_governed_source(original, tenant_id="t1").integrity
    original.write_text("a,b\n1,999\n", encoding="utf-8")
    assert verify_file_integrity(original, rec) is False

    # Schema drift detection
    drift = detect_schema_drift({"a": "Int64", "old": "Utf8"}, {"a": "Float64", "new": "Utf8"})
    assert drift.has_drift is True
    assert drift.added_columns == ["new"]
    assert drift.removed_columns == ["old"]
    assert drift.changed_types == {"a": ("Int64", "Float64")}
