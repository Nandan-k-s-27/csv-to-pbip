"""Dataset loaders for CSV, TSV, and Parquet with encoding and delimiter sniffing."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

import polars as pl

CANDIDATE_ENCODINGS = ("utf-8-sig", "utf-8", "cp1252", "latin-1")
CANDIDATE_DELIMITERS = (",", "\t", ";", "|")


def sniff_encoding(path: Path, sample_bytes: int = 65536) -> str:
    """Detect text file encoding from a leading byte sample."""
    raw = path.read_bytes()[:sample_bytes]
    if raw.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            raw.decode(enc)
            return enc
        except UnicodeDecodeError:
            continue
    return "latin-1"


def sniff_delimiter(path: Path, encoding: str, sample_bytes: int = 16384) -> str:
    """Detect CSV/TSV delimiter using csv.Sniffer with a frequency fallback."""
    if path.suffix.lower() == ".tsv":
        return "\t"
    with path.open("r", encoding=encoding, errors="replace") as fh:
        sample = fh.read(sample_bytes)
    if not sample.strip():
        return ","
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters="".join(CANDIDATE_DELIMITERS))
        if dialect.delimiter in CANDIDATE_DELIMITERS:
            return dialect.delimiter
    except csv.Error:
        pass
    first_line = sample.splitlines()[0]
    counts = {d: first_line.count(d) for d in CANDIDATE_DELIMITERS}
    best = max(counts, key=lambda k: counts[k])
    return best if counts[best] > 0 else ","


def load_dataset(path: Path, max_rows: int | None = None) -> tuple[pl.DataFrame, dict[str, Any]]:
    """Load a CSV, TSV, or Parquet file into a Polars DataFrame with metadata."""
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    suffix = path.suffix.lower()
    if suffix == ".parquet":
        df = pl.read_parquet(path, n_rows=max_rows)
        return df, {"format": "parquet", "encoding": "binary", "delimiter": None}

    if suffix in {".csv", ".tsv", ".txt"}:
        encoding = sniff_encoding(path)
        delimiter = sniff_delimiter(path, encoding)
        if encoding == "utf-8":
            df = pl.read_csv(
                path,
                separator=delimiter,
                encoding="utf8",
                infer_schema_length=10000,
                n_rows=max_rows,
                try_parse_dates=True,
                ignore_errors=True,
            )
        else:
            # Decode non-UTF-8 (cp1252, latin-1) and strip UTF-8 BOM before passing to Polars
            decoded = path.read_bytes().decode(encoding, errors="replace")
            if encoding == "utf-8-sig":
                decoded = decoded.lstrip("\ufeff")
            df = pl.read_csv(
                io.BytesIO(decoded.encode("utf-8")),
                separator=delimiter,
                encoding="utf8",
                infer_schema_length=10000,
                n_rows=max_rows,
                try_parse_dates=True,
                ignore_errors=True,
            )
        return df, {"format": suffix.lstrip("."), "encoding": encoding, "delimiter": delimiter}

    raise ValueError(f"Unsupported file format: {path.suffix}. Expected .csv, .tsv, or .parquet.")
