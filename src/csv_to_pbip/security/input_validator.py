"""Backend input validation against path traversal, wildcard columns, and formula abuse."""

from __future__ import annotations

import re
from pathlib import Path

from csv_to_pbip.ingestion.schema_validator import neutralize_formula_value

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.\- ]{1,128}$")


def validate_requested_columns(columns: list[str]) -> list[str]:
    """Validate requested column identifiers and reject wildcards or injection syntax."""
    if not columns:
        raise ValueError("Requested column list must not be empty.")
    cleaned: list[str] = []
    for raw in columns:
        col = raw.strip()
        if not col or col == "*" or "*" in col:
            raise ValueError("Wildcard or blank column names are forbidden.")
        if any(tok in col for tok in (";", "--", "/*", "*/", "\x00")):
            raise ValueError(f"Disallowed characters in column name '{col}'.")
        cleaned.append(col)
    return cleaned


def validate_safe_identifier(value: str, *, field_name: str = "identifier") -> str:
    """Reject empty or suspicious identifiers (IDs, dataset names, tenant names)."""
    cleaned = value.strip()
    if not _SAFE_IDENT_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid {field_name}.")
    return cleaned


def validate_path_within_root(path: Path, root: Path) -> Path:
    """Reject directory traversal attempts escaping an approved root folder."""
    resolved_root = root.resolve()
    resolved_path = path.resolve()
    if resolved_path != resolved_root and resolved_root not in resolved_path.parents:
        raise ValueError("Path traversal outside allowed root directory is forbidden.")
    return resolved_path


__all__ = [
    "neutralize_formula_value",
    "validate_path_within_root",
    "validate_requested_columns",
    "validate_safe_identifier",
]
