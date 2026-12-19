"""Format detection and extension-vs-content integrity verification for CSV, TSV, and Parquet."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel

DetectedFormat = Literal["csv", "tsv", "parquet"]
ALLOWED_EXTENSIONS: dict[str, DetectedFormat] = {
    ".csv": "csv",
    ".tsv": "tsv",
    ".parquet": "parquet",
}
PARQUET_MAGIC = b"PAR1"
FORBIDDEN_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "pe_executable"),
    (b"\x7fELF", "elf_executable"),
    (b"PK\x03\x04", "zip_or_office_archive"),
    (b"%PDF", "pdf_document"),
    (b"\x89PNG", "png_image"),
    (b"\xff\xd8\xff", "jpeg_image"),
    (b"\x1f\x8b", "gzip_archive"),
)


class FormatDetectionResult(BaseModel):
    """Verified file format, encoding, and delimiter metadata."""

    detected_format: DetectedFormat
    extension: str
    encoding: str
    delimiter: str | None = None
    size_bytes: int


def _sniff_text_encoding(sample: bytes) -> str:
    if sample.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            sample.decode(enc)
            return enc
        except UnicodeDecodeError:
            continue
    return "latin-1"


def _sniff_delimiter(sample_text: str, expected: DetectedFormat) -> str:
    if expected == "tsv":
        return "\t"
    first_lines = [ln for ln in sample_text.splitlines() if ln.strip()][:5]
    if not first_lines:
        return ","
    candidates = (",", ";", "|", "\t")
    scores = {d: sum(ln.count(d) for ln in first_lines) for d in candidates}
    best = max(scores, key=lambda k: scores[k])
    return best if scores[best] > 0 else ","


def detect_and_validate_format(
    path: Path,
    *,
    max_file_size_mb: float = 500.0,
) -> FormatDetectionResult:
    """Validate extension, size, magic bytes, and actual format without trusting filenames."""
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Source file not found or not a regular file: {path}")

    ext = path.suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(
            f"Unsupported file extension '{ext}'. Allowed: {sorted(ALLOWED_EXTENSIONS)}."
        )

    size_bytes = path.stat().st_size
    if size_bytes == 0:
        raise ValueError(f"Source file is empty: {path.name}")
    if size_bytes > int(max_file_size_mb * 1024 * 1024):
        raise ValueError(f"Source file exceeds max_file_size_mb={max_file_size_mb}: {path.name}")

    with path.open("rb") as fh:
        head = fh.read(65536)
        if size_bytes >= 4:
            fh.seek(-4, 2)
            tail = fh.read(4)
        else:
            tail = b""

    expected = ALLOWED_EXTENSIONS[ext]

    if expected == "parquet":
        if not (head.startswith(PARQUET_MAGIC) and tail == PARQUET_MAGIC):
            raise ValueError(
                f"Format mismatch for '{path.name}': extension is .parquet but PAR1 magic bytes are missing."
            )
        return FormatDetectionResult(
            detected_format="parquet",
            extension=ext,
            encoding="binary",
            delimiter=None,
            size_bytes=size_bytes,
        )

    # Reject binary/executable/archive files spoofed as .csv or .tsv
    if head.startswith(PARQUET_MAGIC):
        raise ValueError(
            f"Format mismatch for '{path.name}': Parquet file spoofed with extension '{ext}'."
        )
    for magic, label in FORBIDDEN_MAGIC_PREFIXES:
        if head.startswith(magic):
            raise ValueError(
                f"Disallowed binary content ({label}) detected in '{path.name}' with extension '{ext}'."
            )
    if b"\x00" in head[:4096]:
        raise ValueError(
            f"Null bytes detected in text file '{path.name}'; file may be corrupted or binary."
        )

    encoding = _sniff_text_encoding(head)
    decoded = head.decode(encoding, errors="replace").lstrip("\ufeff")
    delimiter = _sniff_delimiter(decoded, expected)
    lines = decoded.splitlines()
    if expected == "tsv" and (not lines or "\t" not in lines[0]):
        raise ValueError(
            f"Format mismatch for '{path.name}': extension is .tsv but header contains no tab delimiter."
        )
    return FormatDetectionResult(
        detected_format=expected,
        extension=ext,
        encoding=encoding,
        delimiter=delimiter,
        size_bytes=size_bytes,
    )
