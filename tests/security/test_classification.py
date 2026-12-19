"""Tests for multi-signal data classification and conservative handling of uncertain columns."""

from __future__ import annotations

import polars as pl

from csv_to_pbip.governance_fw import classify_dataset, load_governance_config


def test_multi_signal_classification_and_conservative_defaults() -> None:
    cfg = load_governance_config()
    df = pl.DataFrame(
        {
            "customer_name": ["A", "B", "C", "D", "E"],
            "email": ["a@x.com", "b@x.com", "c@x.com", "d@x.com", "e@x.com"],
            "aadhaar_number": [
                "2345 6789 0123",
                "3456 7890 1234",
                "4567 8901 2345",
                "5678 9012 3456",
                "6789 0123 4567",
            ],
            "salary": [50000, 60000, 70000, 80000, 90000],
            "api_key": [
                "AIzaSyDummyKey12345678901234",
                "AIzaSyDummyKey12345678901235",
                "AIzaSyDummyKey12345678901236",
                "AIzaSyDummyKey12345678901237",
                "AIzaSyDummyKey12345678901238",
            ],
            "city": ["Pune", "Delhi", "Pune", "Goa", "Delhi"],
            "revenue": [100.0, 200.0, 300.0, 400.0, 500.0],
            "mystery_text": ["alpha1", "beta2", "gamma3", "delta4", "epsilon5"],
        }
    )
    report = classify_dataset(df, dataset_id="ds_1", config=cfg)
    assert report.columns["api_key"].classification == "HIGHLY_SENSITIVE"
    assert report.columns["aadhaar_number"].classification == "HIGHLY_SENSITIVE"
    assert report.columns["email"].classification == "RESTRICTED"
    assert report.columns["customer_name"].classification == "RESTRICTED"
    assert report.columns["salary"].classification == "CONFIDENTIAL"
    assert report.columns["city"].classification == "INTERNAL"
    assert report.columns["revenue"].classification == "INTERNAL"
    # Unknown high-cardinality text column stays conservatively CONFIDENTIAL & flagged for review
    assert report.columns["mystery_text"].classification == "CONFIDENTIAL"
    assert report.columns["mystery_text"].needs_human_review is True
    assert "mystery_text" in report.review_required_columns
