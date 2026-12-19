"""Heuristic PII detection, masking, and in-memory value fingerprinting for LLM safety."""

from __future__ import annotations

import re
from typing import Any

import polars as pl

from csv_to_pbip.security.patterns import passes_luhn

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}$")
INDIA_MOBILE_RE = re.compile(r"^(?:\+91[-.\s]?)?[6-9]\d{9}$")
SSN_RE = re.compile(r"^(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}$")
INDIA_PAN_RE = re.compile(r"^[A-Z]{5}\d{4}[A-Z]$")
INDIA_AADHAAR_RE = re.compile(r"^[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}$")
IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")
CARD_CANDIDATE_RE = re.compile(r"^[\d\s-]{13,23}$")
SECRET_TOKEN_RE = re.compile(
    r"^(?:AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})$"
)

_TRIVIAL_FINGERPRINT_VALUES = frozenset(
    {
        "true",
        "false",
        "yes",
        "no",
        "null",
        "none",
        "unknown",
        "other",
        "active",
        "inactive",
        "pending",
        "closed",
        "open",
        "masked",
        "redacted",
    }
)

PII_NAME_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"(?:^|_)(e?mail|email_address|mail_id)(?:$|_)", re.IGNORECASE),
        "column_name:email",
    ),
    (
        re.compile(
            r"(?:^|_)(phone|mobile|tel|telephone|cell|whatsapp|contact_no)(?:$|_)",
            re.IGNORECASE,
        ),
        "column_name:phone",
    ),
    (
        re.compile(
            r"(?:^|_)(ssn|social_security|sin|passport|national_id|aadhaar|aadhar|pan|pan_card|gst|gstin|tax_id|tin|ein|driver_licen[cs]e|licen[cs]e_no|licen[cs]e_number)(?:$|_)",
            re.IGNORECASE,
        ),
        "column_name:gov_id",
    ),
    (
        re.compile(
            r"(?:^|_)(first_name|last_name|full_name|customer_name|client_name|person_name|contact_name|user_name|username|patient_name|employee_name|emp_name|holder_name|policy_holder|insured_name|beneficiary|nominee|account_name|owner_name)(?:$|_)",
            re.IGNORECASE,
        ),
        "column_name:person_name",
    ),
    (
        re.compile(
            r"(?:^|_)(home_address|street_address|mailing_address|incident_address|billing_address|shipping_address|residential_address|address|street)(?:$|_)",
            re.IGNORECASE,
        ),
        "column_name:address",
    ),
    (
        re.compile(
            r"(?:^|_)(bank_account|account_number|acct_no|iban|swift|routing_number|ifsc|credit_card|card_number|cvv|password|passwd|secret|api_key|access_token)(?:$|_)",
            re.IGNORECASE,
        ),
        "column_name:financial_or_secret",
    ),
    (
        re.compile(
            r"(?:^|_)(dob|date_of_birth|birth_date|birthdate|mrn|medical_record)(?:$|_)",
            re.IGNORECASE,
        ),
        "column_name:sensitive_personal",
    ),
    (re.compile(r"(?:^|_)(ip_address|ipv4|ipv6)(?:$|_)", re.IGNORECASE), "column_name:network_id"),
]


def _is_credit_card(value: str) -> bool:
    if not CARD_CANDIDATE_RE.match(value):
        return False
    digits = re.sub(r"[\s-]", "", value)
    return passes_luhn(digits)


def detect_pii(col_name: str, sample_values: list[str]) -> tuple[bool, str | None]:
    """Heuristically detect whether a column likely contains PII or sensitive secrets."""
    for pattern, reason in PII_NAME_PATTERNS:
        if pattern.search(col_name):
            return True, reason

    non_empty = [v.strip() for v in sample_values if v and v.strip()]
    if not non_empty:
        return False, None

    total = len(non_empty)
    checks: list[tuple[str, int]] = [
        ("value_pattern:email", sum(1 for v in non_empty if EMAIL_RE.match(v))),
        ("value_pattern:secret_token", sum(1 for v in non_empty if SECRET_TOKEN_RE.match(v))),
        ("value_pattern:ssn", sum(1 for v in non_empty if SSN_RE.match(v))),
        ("value_pattern:india_pan", sum(1 for v in non_empty if INDIA_PAN_RE.match(v))),
        ("value_pattern:india_aadhaar", sum(1 for v in non_empty if INDIA_AADHAAR_RE.match(v))),
        ("value_pattern:credit_card", sum(1 for v in non_empty if _is_credit_card(v))),
        (
            "value_pattern:phone",
            sum(1 for v in non_empty if PHONE_RE.match(v) or INDIA_MOBILE_RE.match(v)),
        ),
        ("value_pattern:ipv4", sum(1 for v in non_empty if IPV4_RE.match(v))),
    ]
    for reason, hits in checks:
        threshold = (
            0.25 if reason in ("value_pattern:secret_token", "value_pattern:credit_card") else 0.5
        )
        if hits > 0 and hits / total >= threshold:
            return True, reason

    return False, None


def mask_sample_rows(rows: list[dict[str, Any]], pii_columns: set[str]) -> list[dict[str, Any]]:
    """Return a copy of sample rows with PII columns replaced by '***MASKED***'."""
    if not pii_columns:
        return rows
    return [
        {k: ("***MASKED***" if k in pii_columns and v is not None else v) for k, v in row.items()}
        for row in rows
    ]


def collect_pii_value_fingerprints(
    df: pl.DataFrame,
    pii_columns: set[str],
    max_values: int = 2000,
) -> frozenset[str]:
    """Collect distinct non-trivial string values from flagged PII columns (in-memory only).

    Used strictly by the outbound DLP egress firewall to verify no raw PII value leaks into
    any LLM prompt. Never persisted to disk or logged.
    """
    values: set[str] = set()
    for col in sorted(pii_columns):
        if col not in df.columns:
            continue
        series = df.get_column(col).drop_nulls().cast(pl.Utf8).unique().head(max_values)
        for raw in series.to_list():
            cleaned = str(raw).strip()
            if len(cleaned) >= 5 and cleaned.lower() not in _TRIVIAL_FINGERPRINT_VALUES:
                values.add(cleaned)
                if len(values) >= max_values:
                    return frozenset(values)
    return frozenset(values)
