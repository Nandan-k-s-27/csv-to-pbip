"""Tests for AST-based DuckDB SQL validation (blocks SELECT *, DDL, file readers, system tables)."""

from __future__ import annotations

from pathlib import Path

import polars as pl
import pytest

from csv_to_pbip.audit import AccessLogger
from csv_to_pbip.data_access import ApprovedDataService, ApprovedQueryService
from csv_to_pbip.governance_fw import (
    PolicyEnforcementEngine,
    Principal,
    classify_dataset,
    load_governance_config,
)
from csv_to_pbip.security import validate_sql_query


def test_sql_ast_validator_and_query_service(tmp_path: Path) -> None:
    approved = {"approved_data": {"city", "revenue"}}

    # Valid analytical query with CTE passes
    ok = validate_sql_query(
        "WITH s AS (SELECT city, revenue FROM approved_data) SELECT city, SUM(revenue) FROM s GROUP BY city",
        approved_columns_by_table=approved,
    )
    assert ok.valid is True, ok.errors

    bad_queries = [
        "SELECT * FROM approved_data",
        "SELECT email FROM approved_data",
        "SELECT city FROM approved_data WHERE email = 'a@b.com'",
        "SELECT city FROM approved_data; DROP TABLE approved_data",
        "DROP TABLE approved_data",
        "SELECT city FROM read_csv_auto('secret.csv')",
        "SELECT city FROM read_parquet('secret.parquet')",
        "SELECT table_name FROM information_schema.tables",
        "SELECT city FROM __vault_tokens",
    ]
    for sql in bad_queries:
        res = validate_sql_query(sql, approved_columns_by_table=approved)
        assert res.valid is False, f"Expected SQL to be rejected: {sql}"

    # End-to-end query service enforces tenant filter independently of SQL
    cfg = load_governance_config()
    logger = AccessLogger(tmp_path / "q_audit.jsonl")
    svc = ApprovedDataService(policy_engine=PolicyEnforcementEngine(cfg), audit_logger=logger)
    qsvc = ApprovedQueryService(svc, logger)
    df = pl.DataFrame(
        {
            "tenant_id": ["t1", "t2"],
            "city": ["Pune", "Paris"],
            "revenue": [100.0, 5000.0],
            "email": ["a@t1.com", "b@t2.com"],
        }
    )
    cls_rep = classify_dataset(df, dataset_id="ds_q", config=cfg)
    svc.register_dataset(
        dataset_id="ds_q",
        tenant_id="t1",
        owner_id="u1",
        source_sha256="hashq",
        df=df,
        classification=cls_rep,
    )
    principal = Principal(
        user_id="bot",
        role="ai_agent",
        tenant_id="t1",
        agent_id="bot",
        is_agent=True,
        dataset_grants=frozenset({"ds_q"}),
    )
    rows = qsvc.execute_approved_query(
        principal, "ds_q", "SELECT city, SUM(revenue) AS rev FROM approved_data GROUP BY city"
    )
    assert rows == [{"city": "Pune", "rev": 100.0}]

    with pytest.raises(PermissionError):
        qsvc.execute_approved_query(principal, "ds_q", "SELECT email FROM approved_data")
    with pytest.raises(PermissionError):
        qsvc.execute_approved_query(principal, "ds_q", "SELECT * FROM approved_data")
