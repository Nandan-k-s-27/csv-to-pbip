"""Chunk-based streaming CSV loader preserving immutable source files."""

from __future__ import annotations

import csv
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import polars as pl

from csv_to_pbip.ingestion.schema_validator import (
    SchemaValidationResult,
    inspect_cell_active_content,
    validate_headers,
)


@dataclass
class ChunkLoadStats:
    """Runtime accounting for chunked text ingestion (never stores raw client values)."""

    schema: SchemaValidationResult
    rows_scanned: int = 0
    malformed_rows: int = 0
    formula_cells_detected: int = 0
    script_cells_detected: int = 0
    scan_complete: bool = True
    chunks_processed: int = 0
    sample_errors: list[str] = field(default_factory=list)


def iter_delimited_chunks(
    path: Path,
    *,
    encoding: str,
    delimiter: str,
    chunk_rows: int = 10_000,
    max_scan_rows: int | None = 200_000,
    stats: ChunkLoadStats | None = None,
) -> Iterator[pl.DataFrame]:
    """Stream CSV/TSV rows in bounded Polars DataFrame chunks without full-file loading."""
    with path.open("r", encoding=encoding, errors="replace", newline="") as fh:
        reader = csv.reader(fh, delimiter=delimiter)
        try:
            raw_headers = next(reader)
        except StopIteration as exc:
            raise ValueError(f"Delimited file contains no header row: {path.name}") from exc

        schema_res = validate_headers(raw_headers)
        headers = schema_res.normalized_headers
        expected_width = len(headers)

        if stats is not None:
            stats.schema = schema_res

        batch: list[list[str | None]] = []
        total_rows = 0

        def _flush(rows: list[list[str | None]]) -> pl.DataFrame:
            data = {
                headers[idx]: [r[idx] for r in rows]
                for idx in range(expected_width)
            }
            return pl.DataFrame(data, schema={h: pl.Utf8 for h in headers})

        for row in reader:
            if max_scan_rows is not None and total_rows >= max_scan_rows:
                if stats is not None:
                    stats.scan_complete = False
                break
            if not row:
                continue
            if len(row) != expected_width:
                if stats is not None:
                    stats.malformed_rows += 1
                    stats.schema.malformed_rows += 1
                if len(row) < expected_width:
                    padded: list[str | None] = [*row, *([None] * (expected_width - len(row)))]
                else:
                    padded = list(row[:expected_width])
            else:
                padded = list(row)

            for cell in padded:
                if cell is None:
                    continue
                is_formula, is_script = inspect_cell_active_content(cell)
                if is_formula and stats is not None:
                    stats.formula_cells_detected += 1
                    stats.schema.formula_cells_detected += 1
                if is_script and stats is not None:
                    stats.script_cells_detected += 1
                    stats.schema.script_cells_detected += 1

            batch.append(padded)
            total_rows += 1
            if stats is not None:
                stats.rows_scanned = total_rows

            if len(batch) >= chunk_rows:
                if stats is not None:
                    stats.chunks_processed += 1
                yield _flush(batch)
                batch = []

        if batch:
            if stats is not None:
                stats.chunks_processed += 1
            yield _flush(batch)


def iter_csv_chunks(
    path: Path,
    *,
    encoding: str = "utf-8",
    delimiter: str = ",",
    chunk_rows: int = 10_000,
    max_scan_rows: int | None = 200_000,
    stats: ChunkLoadStats | None = None,
) -> Iterator[pl.DataFrame]:
    """Stream CSV file in fixed-size Polars DataFrame chunks."""
    yield from iter_delimited_chunks(
        path,
        encoding=encoding,
        delimiter=delimiter,
        chunk_rows=chunk_rows,
        max_scan_rows=max_scan_rows,
        stats=stats,
    )
