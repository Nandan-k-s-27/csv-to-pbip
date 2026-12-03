"""Heuristic PII detection and masking for LLM prompt safety."""

from __future__ import annotations

import re
from typing import Any

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}$")

PII_NAME_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|_)(e?mail|email_address)(?:$|_)", re.I), "column_name:email"),
    (re.compile(r"(?:^|_)(phone|mobile|tel|telephone|cell)(?:$|_)", re.I), "column_name:phone"),
    (re.compile(r"(?:^|_)(ssn|social_security|sin|passport)(?:$|_)", re.I), "column_name:gov_id"),
    (
        re.compile(
            r"(?:^|_)(first_name|last_name|full_name|customer_name|person_name|contact_name)(?:$|_)",
            re.I,
        ),
        "column_name:person_name",
    ),
    (
        re.compile(
            r"(?:^|_)(home_address|street_address|mailing_address|incident_address)(?:$|_)", re.I
        ),
        "column_name:address",
    ),
]


def detect_pii(col_name: str, sample_values: list[str]) -> tuple[bool, str | None]:
    """Heuristically detect whether a column likely contains PII."""
    for pattern, reason in PII_NAME_PATTERNS:
        if pattern.search(col_name):
            return True, reason

    non_empty = [v.strip() for v in sample_values if v and v.strip()]
    if not non_empty:
        return False, None

    email_hits = sum(1 for v in non_empty if EMAIL_RE.match(v))
    if email_hits / len(non_empty) >= 0.5:
        return True, "value_pattern:email"

    phone_hits = sum(1 for v in non_empty if PHONE_RE.match(v))
    if phone_hits / len(non_empty) >= 0.5:
        return True, "value_pattern:phone"

    return False, None


def mask_sample_rows(rows: list[dict[str, Any]], pii_columns: set[str]) -> list[dict[str, Any]]:
    """Return a copy of sample rows with PII columns replaced by '***MASKED***'."""
    if not pii_columns:
        return rows
    masked: list[dict[str, Any]] = []
    for row in rows:
        masked.append(
            {k: ("***MASKED***" if k in pii_columns and v is not None else v) for k, v in row.items()}
        )
    return masked
