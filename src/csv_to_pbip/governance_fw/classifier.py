"""Multi-signal automatic column classifier (name + dtype + regex + Presidio + stats + YAML)."""

from __future__ import annotations

import re

import polars as pl

from csv_to_pbip.governance_fw.models import (
    CLASSIFICATION_RANK,
    ColumnClassification,
    DataClassification,
    DatasetClassificationReport,
    SensitiveDomain,
)
from csv_to_pbip.governance_fw.pii_detector import detect_column_pii
from csv_to_pbip.governance_fw.policy_config import GovernanceConfig
from csv_to_pbip.governance_fw.presidio_engine import PresidioEngine

_NAME_RULES: list[tuple[re.Pattern[str], DataClassification, SensitiveDomain, str, float]] = [
    (
        re.compile(
            r"(?:^|_)(password|passwd|secret|secret_key|api_key|access_token|private_key|credential|jwt)(?:$|_)",
            re.IGNORECASE,
        ),
        "HIGHLY_SENSITIVE",
        "technical",
        "technical_secret",
        0.98,
    ),
    (
        re.compile(
            r"(?:^|_)(aadhaar|aadhar|ssn|social_security|passport|passport_number|pan|pan_card|tax_id|tin|ein|national_id|credit_card|card_number|cvv|bank_account|iban|swift|ifsc|routing_number)(?:$|_)",
            re.IGNORECASE,
        ),
        "HIGHLY_SENSITIVE",
        "identity",
        "gov_or_financial_id",
        0.96,
    ),
    (
        re.compile(
            r"(?:^|_)(e?mail|email_address|client_email|customer_email|phone|phone_number|mobile|tel|telephone|whatsapp|home_address|street_address|mailing_address|billing_address|shipping_address|address|dob|date_of_birth|birth_date|mrn|medical_record)(?:$|_)",
            re.IGNORECASE,
        ),
        "RESTRICTED",
        "identity",
        "direct_pii",
        0.94,
    ),
    (
        re.compile(
            r"(?:^|_)(first_name|last_name|full_name|customer_name|client_name|employee_name|patient_name|person_name|contact_name|holder_name|beneficiary|nominee|user_name|username)(?:$|_)",
            re.IGNORECASE,
        ),
        "RESTRICTED",
        "identity",
        "person_name",
        0.90,
    ),
    (
        re.compile(
            r"(?:^|_)(salary|compensation|payroll|wage|bonus|payment|transaction|account_balance)(?:$|_)",
            re.IGNORECASE,
        ),
        "CONFIDENTIAL",
        "financial",
        "financial_sensitive",
        0.88,
    ),
    (
        re.compile(
            r"(?:^|_)(customer_id|client_id|employee_id|policy_number|user_id|patient_id|account_id|contract_id|agreement|supplier)(?:$|_)",
            re.IGNORECASE,
        ),
        "CONFIDENTIAL",
        "business",
        "business_identifier",
        0.84,
    ),
    (
        re.compile(
            r"(?:^|_)(revenue|premium|gross_premium|new_premium|sales|cost|profit|margin|price|amount)(?:$|_)",
            re.IGNORECASE,
        ),
        "INTERNAL",
        "financial",
        "financial_metric",
        0.82,
    ),
    (
        re.compile(r"(?:^|_)(ip_address|ipv4|ipv6|mac_address|device_id)(?:$|_)", re.IGNORECASE),
        "RESTRICTED",
        "technical",
        "network_identifier",
        0.88,
    ),
    (
        re.compile(
            r"(?:^|_)(city|region|branch|country|state|category|product|department|status|quarter|year|month|date|order_date|purchase_date)(?:$|_)",
            re.IGNORECASE,
        ),
        "INTERNAL",
        "business",
        "business_dimension",
        0.80,
    ),
]

_ENTITY_TO_CLASS: dict[str, tuple[DataClassification, SensitiveDomain]] = {
    "API_KEY_OR_SECRET": ("HIGHLY_SENSITIVE", "technical"),
    "CREDIT_CARD": ("HIGHLY_SENSITIVE", "financial"),
    "US_SSN": ("HIGHLY_SENSITIVE", "identity"),
    "INDIA_PAN": ("HIGHLY_SENSITIVE", "identity"),
    "INDIA_AADHAAR": ("HIGHLY_SENSITIVE", "identity"),
    "BANK_ACCOUNT": ("HIGHLY_SENSITIVE", "financial"),
    "PASSPORT_NUMBER": ("HIGHLY_SENSITIVE", "identity"),
    "EMAIL_ADDRESS": ("RESTRICTED", "identity"),
    "PHONE_NUMBER": ("RESTRICTED", "identity"),
    "IP_ADDRESS": ("RESTRICTED", "technical"),
    "PERSON": ("RESTRICTED", "identity"),
    "LOCATION": ("CONFIDENTIAL", "identity"),
}


def _raise_class(current: DataClassification, candidate: DataClassification) -> DataClassification:
    return candidate if CLASSIFICATION_RANK[candidate] > CLASSIFICATION_RANK[current] else current


def classify_dataset(
    df: pl.DataFrame,
    *,
    dataset_id: str,
    config: GovernanceConfig | None = None,
    engine: PresidioEngine | None = None,
    scan_complete: bool = True,
    tenant_id: str | None = None,
    uncertainty_threshold: float = 0.7,
) -> DatasetClassificationReport:
    """Classify every column using name, dtype, regex, Presidio, stats, and client YAML rules."""
    analyzer = engine or PresidioEngine()
    cfg = config or GovernanceConfig()
    tenant_cols = (
        cfg.tenant_overrides[tenant_id].column_policies
        if (tenant_id and tenant_id in cfg.tenant_overrides)
        else {}
    )

    col_results: dict[str, ColumnClassification] = {}
    sensitive_cols: list[str] = []
    review_cols: list[str] = []

    for col in df.columns:
        series = df.get_column(col)
        dtype_str = str(series.dtype)
        classification: DataClassification = "INTERNAL"
        domain: SensitiveDomain = "general"
        categories: list[str] = []
        signals: list[str] = [f"dtype:{dtype_str}"]
        confidence = 0.55

        # Signal 1: Column-name heuristics
        matched_name = False
        for pattern, cls_level, dom, cat, score in _NAME_RULES:
            if pattern.search(col):
                classification = _raise_class(classification, cls_level)
                domain = dom
                categories.append(cat)
                signals.append(f"column_name:{cat}")
                confidence = max(confidence, score)
                matched_name = True

        # Signal 2 & 3: Presidio + regex/context/Luhn value inspection on column values
        pii_report = detect_column_pii(series, col, engine=analyzer)
        if pii_report.entity_counts:
            for ent_type in pii_report.entity_counts:
                mapped = _ENTITY_TO_CLASS.get(ent_type)
                if mapped is not None:
                    ent_cls, ent_dom = mapped
                    classification = _raise_class(classification, ent_cls)
                    if domain == "general":
                        domain = ent_dom
                categories.append(f"entity:{ent_type}")
            signals.append(f"value_scan:{pii_report.engine_used}")
            confidence = max(confidence, pii_report.max_score)

        # Signal 4: Statistical profiling (high-cardinality text treated conservatively!)
        row_count = df.height
        non_null = series.drop_nulls()
        distinct = int(non_null.n_unique()) if non_null.len() > 0 else 0
        card_ratio = (distinct / row_count) if row_count > 0 else 0.0
        if (
            series.dtype == pl.Utf8
            and row_count >= 5
            and card_ratio >= 0.8
            and not matched_name
            and not pii_report.entity_counts
        ):
            classification = _raise_class(classification, "CONFIDENTIAL")
            categories.append("high_cardinality_text")
            signals.append("stats:high_cardinality_text")
            confidence = min(confidence, 0.6)

        # Signal 5: Client YAML policy hints (note: explicit BLOCK raises classification floor)
        low_col = col.lower()
        explicit_action = tenant_cols.get(low_col) or cfg.column_policies.get(low_col)
        if explicit_action is not None:
            signals.append(f"client_policy:{explicit_action}")
            if explicit_action == "BLOCK":
                classification = _raise_class(classification, "RESTRICTED")
                confidence = max(confidence, 0.95)
            elif explicit_action in ("TOKENIZE", "HASH", "MASK", "REDACT"):
                classification = _raise_class(classification, "CONFIDENTIAL")
                confidence = max(confidence, 0.90)

        # Unknown/unclassified text columns stay conservative (never silently PUBLIC)
        needs_review = confidence < uncertainty_threshold and explicit_action is None
        if (
            not matched_name
            and not pii_report.entity_counts
            and explicit_action is None
            and series.dtype == pl.Utf8
        ):
            classification = _raise_class(classification, "CONFIDENTIAL")
            signals.append("conservative_default:unclassified_text")
            needs_review = True

        result = ColumnClassification(
            column_name=col,
            classification=classification,
            domain=domain,
            categories=sorted(set(categories)),
            confidence=round(confidence, 3),
            signals=signals,
            needs_human_review=needs_review,
            presidio_entities=pii_report.entity_counts,
        )
        col_results[col] = result
        if CLASSIFICATION_RANK[classification] >= CLASSIFICATION_RANK["CONFIDENTIAL"]:
            sensitive_cols.append(col)
        if needs_review:
            review_cols.append(col)

    return DatasetClassificationReport(
        dataset_id=dataset_id,
        scan_status="FULLY_SCANNED" if scan_complete else "NOT_FULLY_SCANNED",
        engine_used=analyzer.engine_name,
        columns=col_results,
        sensitive_columns=sorted(sensitive_cols),
        review_required_columns=sorted(review_cols),
    )
