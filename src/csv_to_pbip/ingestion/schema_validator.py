"""Schema validation, malformed-row accounting, and static formula/script inspection."""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

_FORMULA_PREFIX_RE = re.compile(r"^[=+\-@\t\r].+")
_FORMULA_DANGER_RE = re.compile(
    r"^(?:=\s*(?:cmd|powershell|mshta|system|importxml|importdata|importfeed|hyperlink|dde|call|exec)\b|[=+\-@][A-Za-z_]+\()",
    re.I,
)
_SCRIPT_CONTENT_RE = re.compile(
    r"(?:<script\b|javascript:|vbscript:|eval\s*\(|exec\s*\(|__import__\s*\(|subprocess\.|os\.system\s*\(|powershell\s+-)",
    re.I,
)


class SchemaIssue(BaseModel):
    """Non-sensitive description of a structural or active-content issue."""

    code: str
    severity: str
    column: str | None = None
    message: str
    count: int = 1


class SchemaValidationResult(BaseModel):
    """Outcome of validating dataset headers and active-content risks."""

    valid: bool
    normalized_headers: list[str] = Field(default_factory=list)
    duplicate_columns: list[str] = Field(default_factory=list)
    missing_column_indices: list[int] = Field(default_factory=list)
    formula_cells_detected: int = 0
    script_cells_detected: int = 0
    malformed_rows: int = 0
    issues: list[SchemaIssue] = Field(default_factory=list)


def validate_headers(raw_headers: list[str]) -> SchemaValidationResult:
    """Detect missing names and duplicate column headers deterministically."""
    issues: list[SchemaIssue] = []
    missing_indices: list[int] = []
    seen: dict[str, int] = {}
    duplicates: list[str] = []
    normalized: list[str] = []

    if not raw_headers:
        return SchemaValidationResult(
            valid=False,
            issues=[SchemaIssue(code="empty_header", severity="error", message="Dataset has no columns.")],
        )

    for idx, raw in enumerate(raw_headers):
        cleaned = raw.strip().lstrip("\ufeff")
        if not cleaned:
            missing_indices.append(idx)
            cleaned = f"unnamed_col_{idx}"
            issues.append(
                SchemaIssue(
                    code="missing_column_name",
                    severity="warning",
                    column=cleaned,
                    message=f"Column at index {idx} had a blank name; assigned '{cleaned}'.",
                )
            )
        key = cleaned.lower()
        if key in seen:
            duplicates.append(cleaned)
            seen[key] += 1
            deduped = f"{cleaned}_{seen[key]}"
            issues.append(
                SchemaIssue(
                    code="duplicate_column",
                    severity="error",
                    column=cleaned,
                    message=f"Duplicate column name detected: '{cleaned}'.",
                )
            )
            normalized.append(deduped)
        else:
            seen[key] = 1
            normalized.append(cleaned)

    has_error = any(i.severity == "error" for i in issues)
    return SchemaValidationResult(
        valid=not has_error,
        normalized_headers=normalized,
        duplicate_columns=duplicates,
        missing_column_indices=missing_indices,
        issues=issues,
    )


def inspect_cell_active_content(value: str) -> tuple[bool, bool]:
    """Return (is_formula_like, is_script_like) without executing anything."""
    stripped = value.strip()
    if not stripped:
        return False, False
    is_formula = bool(_FORMULA_DANGER_RE.match(stripped))
    if not is_formula and stripped[0] in ("=", "@") and _FORMULA_PREFIX_RE.match(stripped):
        is_formula = True
    is_script = bool(_SCRIPT_CONTENT_RE.search(stripped))
    return is_formula, is_script


def neutralize_formula_value(value: str) -> str:
    """Prefix spreadsheet formula triggers so downstream tools treat cells as literal text."""
    if not value:
        return value
    if value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{value}"
    return value
