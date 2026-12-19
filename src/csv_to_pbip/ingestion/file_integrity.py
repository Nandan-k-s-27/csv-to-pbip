"""Streaming SHA-256 integrity hashing and immutable dataset manifest generation."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class DatasetIntegrityRecord(BaseModel):
    """Immutable metadata record for a governed client source file."""

    model_config = ConfigDict(frozen=True)

    dataset_id: str
    tenant_id: str
    source_name: str
    file_format: str
    sha256: str
    size_bytes: int
    ingested_at_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    immutable: bool = True


def compute_file_sha256(path: Path, chunk_bytes: int = 1024 * 1024) -> str:
    """Compute SHA-256 hex digest using constant-memory streaming reads."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk_bytes):
            digest.update(block)
    return digest.hexdigest()


def create_integrity_record(
    path: Path,
    *,
    file_format: str,
    tenant_id: str,
    dataset_id: str | None = None,
) -> DatasetIntegrityRecord:
    """Build an immutable DatasetIntegrityRecord without mutating the source file."""
    return DatasetIntegrityRecord(
        dataset_id=dataset_id or f"ds_{uuid.uuid4().hex[:16]}",
        tenant_id=tenant_id,
        source_name=path.name,
        file_format=file_format,
        sha256=compute_file_sha256(path),
        size_bytes=path.stat().st_size,
        immutable=True,
    )


def verify_file_integrity(path: Path, record: DatasetIntegrityRecord) -> bool:
    """Return True iff the source file matches its recorded SHA-256 hash and byte size."""
    if not path.is_file():
        return False
    if path.stat().st_size != record.size_bytes:
        return False
    return compute_file_sha256(path) == record.sha256
