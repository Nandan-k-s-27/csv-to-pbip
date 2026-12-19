"""Unified governed ingestion layer for immutable CSV, TSV, and Parquet sources."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import polars as pl

from csv_to_pbip.ingestion.csv_loader import ChunkLoadStats, iter_csv_chunks
from csv_to_pbip.ingestion.file_detector import FormatDetectionResult, detect_and_validate_format
from csv_to_pbip.ingestion.file_integrity import (
    DatasetIntegrityRecord,
    compute_file_sha256,
    create_integrity_record,
    verify_file_integrity,
)
from csv_to_pbip.ingestion.parquet_loader import (
    ParquetLoadStats,
    iter_parquet_batches,
    read_parquet_metadata,
)
from csv_to_pbip.ingestion.schema_validator import SchemaValidationResult
from csv_to_pbip.ingestion.tsv_loader import iter_tsv_chunks


@dataclass
class GovernedIngestionHandle:
    """Validated immutable ingestion handle yielding bounded chunks/batches."""

    source_path: Path
    format_info: FormatDetectionResult
    integrity: DatasetIntegrityRecord
    chunk_rows: int = 10_000
    max_scan_rows: int | None = 200_000
    parquet_metadata: dict[str, str] = field(default_factory=dict)
    rows_scanned: int = 0
    malformed_rows: int = 0
    formula_cells_detected: int = 0
    script_cells_detected: int = 0
    scan_complete: bool = True
    schema_validation: SchemaValidationResult | None = None

    def iter_batches(self) -> Iterator[pl.DataFrame]:
        """Stream chunks/batches while recording structural and active-content metrics."""
        fmt = self.format_info.detected_format
        if fmt == "parquet":
            p_stats = ParquetLoadStats(schema=SchemaValidationResult(valid=True))
            yield from iter_parquet_batches(
                self.source_path,
                batch_rows=self.chunk_rows,
                max_scan_rows=self.max_scan_rows,
                stats=p_stats,
            )
            self.rows_scanned = p_stats.rows_scanned
            self.formula_cells_detected = p_stats.formula_cells_detected
            self.script_cells_detected = p_stats.script_cells_detected
            self.scan_complete = p_stats.scan_complete
            self.schema_validation = p_stats.schema
            self.parquet_metadata = p_stats.metadata_entries
            return

        c_stats = ChunkLoadStats(schema=SchemaValidationResult(valid=True))
        if fmt == "tsv":
            gen = iter_tsv_chunks(
                self.source_path,
                encoding=self.format_info.encoding,
                chunk_rows=self.chunk_rows,
                max_scan_rows=self.max_scan_rows,
                stats=c_stats,
            )
        else:
            gen = iter_csv_chunks(
                self.source_path,
                encoding=self.format_info.encoding,
                delimiter=self.format_info.delimiter or ",",
                chunk_rows=self.chunk_rows,
                max_scan_rows=self.max_scan_rows,
                stats=c_stats,
            )
        yield from gen
        self.rows_scanned = c_stats.rows_scanned
        self.malformed_rows = c_stats.malformed_rows
        self.formula_cells_detected = c_stats.formula_cells_detected
        self.script_cells_detected = c_stats.script_cells_detected
        self.scan_complete = c_stats.scan_complete
        self.schema_validation = c_stats.schema


def open_governed_source(
    path: Path,
    *,
    tenant_id: str,
    chunk_rows: int = 10_000,
    max_scan_rows: int | None = 200_000,
    max_file_size_mb: float = 500.0,
) -> GovernedIngestionHandle:
    """Validate format, compute SHA-256 integrity record, and return a streaming handle."""
    fmt_info = detect_and_validate_format(path, max_file_size_mb=max_file_size_mb)
    integrity = create_integrity_record(
        path,
        file_format=fmt_info.detected_format,
        tenant_id=tenant_id,
    )
    pq_meta = read_parquet_metadata(path) if fmt_info.detected_format == "parquet" else {}
    return GovernedIngestionHandle(
        source_path=path,
        format_info=fmt_info,
        integrity=integrity,
        chunk_rows=chunk_rows,
        max_scan_rows=max_scan_rows,
        parquet_metadata=pq_meta,
    )


__all__ = [
    "DatasetIntegrityRecord",
    "FormatDetectionResult",
    "GovernedIngestionHandle",
    "SchemaValidationResult",
    "compute_file_sha256",
    "detect_and_validate_format",
    "open_governed_source",
    "read_parquet_metadata",
    "verify_file_integrity",
]
