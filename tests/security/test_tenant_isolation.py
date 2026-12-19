"""Tests for cross-tenant isolation, row-level filtering, and least-privilege tool permissions."""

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
from csv_to_pbip.security import ToolPermissionDeniedError


def test_cross_tenant_isolation_and_tool_permissions(tmp_path: Path) -> None:
    cfg = load_governance_config()
    logger = AccessLogger(tmp_path / "audit.jsonl")
    svc = ApprovedDataService(policy_engine=PolicyEnforcementEngine(cfg), audit_logger=logger)
    qsvc = ApprovedQueryService(svc, logger)

    df = pl.DataFrame(
        {
            "tenant_id": ["tenant_a", "tenant_b"],
            "city": ["Pune", "London"],
            "revenue": [100.0, 999.0],
            "email": ["a@tenant-a.com", "b@tenant-b.com"],
        }
    )
    cls_rep = classify_dataset(df, dataset_id="ds_a", config=cfg)
    svc.register_dataset(
        dataset_id="ds_a",
        tenant_id="tenant_a",
        owner_id="owner_a",
        source_sha256="abc123",
        df=df,
        classification=cls_rep,
        tenant_column="tenant_id",
    )

    # Tenant B denied immediately
    intruder = Principal(
        user_id="eve", role="analyst", tenant_id="tenant_b", dataset_grants=frozenset({"ds_a"})
    )
    with pytest.raises(PermissionError, match="Cross-tenant"):
        svc.get_sanitized_data(intruder, "ds_a", ["city", "revenue"])

    # Tenant A only sees Tenant A rows (row-level filter!)
    alice = Principal(
        user_id="alice",
        role="ai_agent",
        tenant_id="tenant_a",
        agent_id="agent_a",
        is_agent=True,
        dataset_grants=frozenset({"ds_a"}),
    )
    rows, _ = svc.get_sanitized_data(alice, "ds_a", ["city", "revenue"])
    assert rows == [{"city": "Pune", "revenue": 100.0}]

    # Viewer role cannot invoke get_sanitized_data or execute_approved_query
    viewer = Principal(
        user_id="vic", role="viewer", tenant_id="tenant_a", dataset_grants=frozenset({"ds_a"})
    )
    with pytest.raises(ToolPermissionDeniedError):
        svc.get_sanitized_data(viewer, "ds_a", ["city"])
    with pytest.raises(ToolPermissionDeniedError):
        qsvc.execute_approved_query(viewer, "ds_a", "SELECT city FROM approved_data")
