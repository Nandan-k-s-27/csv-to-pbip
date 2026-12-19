"""Chunk-based streaming TSV loader."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import polars as pl

from csv_to_pbip.ingestion.csv_loader import ChunkLoadStats, iter_delimited_chunks


def iter_tsv_chunks(
    path: Path,
    *,
    encoding: str = "utf-8",
    chunk_rows: int = 10_000,
    max_scan_rows: int | None = 200_000,
    stats: ChunkLoadStats | None = None,
) -> Iterator[pl.DataFrame]:
    """Stream TSV file in fixed-size Polars DataFrame chunks using tab delimiter."""
    yield from iter_delimited_chunks(
        path,
        encoding=encoding,
        delimiter="\t",
        chunk_rows=chunk_rows,
        max_scan_rows=max_scan_rows,
        stats=stats,
    )
