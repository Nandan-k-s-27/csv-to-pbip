"""Tests for structured column-level PII detection across CSV, TSV, and Parquet values."""

from __future__ import annotations

import polars as pl

from csv_to_pbip.governance_fw import PresidioEngine, detect_column_pii


def test_aadhaar_pan_email_phone_and_hidden_pii_columns() -> None:
    engine = PresidioEngine()
    status = engine.status()
    assert status.engine_name in ("microsoft_presidio", "deterministic_builtin")

    aadhaar_rep = detect_column_pii(
        pl.Series("misc_col_1", ["2345 6789 0123", "3456-7890-1234", "safe"]),
        "misc_col_1",
        engine=engine,
    )
    assert aadhaar_rep.is_pii is True
    assert "INDIA_AADHAAR" in aadhaar_rep.entity_counts

    hidden_email = detect_column_pii(
        pl.Series("notes", ["reach alice@corp.in today", "no contact", "bob@corp.in"]),
        "notes",
        engine=engine,
    )
    assert hidden_email.is_pii is True
    assert "EMAIL_ADDRESS" in hidden_email.entity_counts

    hidden_phone = detect_column_pii(
        pl.Series("comment", ["call +91 98765 43210", "follow up tomorrow", "call 91234 56789"]),
        "comment",
        engine=engine,
    )
    assert hidden_phone.is_pii is True
    assert "PHONE_NUMBER" in hidden_phone.entity_counts

    hidden_pan = detect_column_pii(
        pl.Series("ref", ["ABCDE1234F", "ok", "ok"]),
        "ref",
        engine=engine,
    )
    assert hidden_pan.is_pii is True
    assert "INDIA_PAN" in hidden_pan.entity_counts

    clean_col = detect_column_pii(
        pl.Series("city", ["Pune", "Mumbai", "Bengaluru"]),
        "city",
        engine=engine,
    )
    assert clean_col.is_pii is False
