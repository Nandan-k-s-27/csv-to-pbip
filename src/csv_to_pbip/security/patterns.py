"""Shared deterministic PII/secret detection primitives (single source of truth)."""

from __future__ import annotations

import re

EMAIL_VALUE_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
US_SSN_VALUE_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
INDIA_PAN_VALUE_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
INDIA_AADHAAR_VALUE_RE = re.compile(r"\b[2-9]\d{3}(?:[\s-]\d{4}[\s-]\d{4}|\d{8})\b")
PHONE_VALUE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[-.\s](?:\(?\d{2,4}\)?[-.\s]\d{3,4}[-.\s]\d{3,4}|\d{4,5}[-.\s]\d{4,5})"
    r"|\(\d{3}\)[-.\s]?\d{3}[-.\s]\d{4}|\d{3}-\d{3}-\d{4}|[6-9]\d{4}[-.\s]\d{5}|[6-9]\d{9})(?!\d)"
)
PASSPORT_VALUE_RE = re.compile(r"\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b")
IPV4_VALUE_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SECRET_VALUE_RE = re.compile(
    r"\b(?:AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)
CREDIT_CARD_VALUE_RE = re.compile(r"(?<![A-Za-z0-9_-])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9_-])")
BANK_ACCOUNT_VALUE_RE = re.compile(r"(?<!\d)\d{9,18}(?!\d)")


def passes_luhn(digits: str) -> bool:
    """Validate credit/payment card digit strings using the Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0
