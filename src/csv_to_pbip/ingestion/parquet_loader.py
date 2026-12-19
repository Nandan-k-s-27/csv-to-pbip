"""Batch-based PyArrow Parquet loader with metadata inspection and scan completeness tracking."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import polars as pl
import pyarrow as pa
import pyarrow.parquet as pq

from csv_to_pbip.ingestion.schema_validator import (
    SchemaValidationResult,
    inspect_cell_active_content,
    validate_headers,
)


@dataclass
class ParquetLoadStats:
    """Accounting metadata from batched Parquet ingestion (never stores raw values)."""

    schema: SchemaValidationResult
    rows_scanned: int = 0
    total_file_rows: int = 0
    formula_cells_detected: int = 0
    script_cells_detected: int = 0
    scan_complete: bool = True
    batches_processed: int = 0
    metadata_entries: dict[str, str] = field(default_factory=dict)


def _decode_arrow_metadata(pf: pq.ParquetFile) -> dict[str, str]:
    raw_meta = pf.schema_arrow.metadata or {}
    return {
        k.decode("utf-8", errors="replace"): v.decode("utf-8", errors="replace")
        for k, v in raw_meta.items()
    }


def read_parquet_metadata(path: Path) -> dict[str, str]:
    """Read Parquet key-value metadata safely as decoded strings (never executed)."""
    return _decode_arrow_metadata(pq.ParquetFile(path))


def iter_parquet_batches(
    path: Path,
    *,
    batch_rows: int = 10_000,
    max_scan_rows: int | None = 200_000,
    stats: ParquetLoadStats | None = None,
) -> Iterator[pl.DataFrame]:
    """Stream a Parquet file in bounded Arrow record batches converted to Polars."""
    try:
        pf = pq.ParquetFile(path)
    except (pa.ArrowInvalid, OSError) as exc:
        raise ValueError(f"Corrupted or unreadable Parquet file '{path.name}': {exc}") from exc

    schema_res = validate_headers(list(pf.schema_arrow.names))
    if stats is not None:
        stats.schema = schema_res
        stats.total_file_rows = int(pf.metadata.num_rows)
        stats.metadata_entries = _decode_arrow_metadata(pf)

    total_rows = 0
    for record_batch in pf.iter_batches(batch_size=batch_rows):
        if max_scan_rows is not None and total_rows >= max_scan_rows:
            if stats is not None:
                stats.scan_complete = False
            break

        table = pa.Table.from_batches([record_batch])
        if max_scan_rows is not None and total_rows + table.num_rows > max_scan_rows:
            table = table.slice(0, max_scan_rows - total_rows)
            if stats is not None:
                stats.scan_complete = False

        # Ensure unique normalized column names even if source had duplicates
        if schema_res.normalized_headers != list(table.column_names):
            table = table.rename_columns(schema_res.normalized_headers)

        frame = pl.from_arrow(table)
        if not isinstance(frame, pl.DataFrame):
            frame = frame.to_frame()

        if stats is not None:
            for col in frame.columns:
                if frame.schema[col] == pl.Utf8:
                    for val in frame.get_column(col).drop_nulls().to_list():
                        is_f, is_s = inspect_cell_active_content(str(val))
                        if is_f:
                            stats.formula_cells_detected += 1
                            stats.schema.formula_cells_detected += 1
                        if is_s:
                            stats.script_cells_detected += 1
                            stats.schema.script_cells_detected += 1
            stats.batches_processed += 1

        total_rows += frame.height
        if stats is not None:
            stats.rows_scanned = total_rows
        yield frame

    if stats is not None and stats.total_file_rows > stats.rows_scanned:
        stats.scan_complete = False
