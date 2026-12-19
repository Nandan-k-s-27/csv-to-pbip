"""Tests for masking, non-reversible hashing, keyed tokenization, and TokenVault access control."""

from __future__ import annotations

import polars as pl
import pytest

from csv_to_pbip.governance_fw import (
    AccessRequest,
    PolicyEnforcementEngine,
    Principal,
    classify_dataset,
    load_governance_config,
)
from csv_to_pbip.sanitization import (
    TokenVault,
    VaultAccessDeniedError,
    apply_sanitization,
    full_mask,
    non_reversible_hash,
    partial_mask,
)


def test_masking_and_keyed_tokenization_vault_isolation() -> None:
    assert full_mask("Rahul Sharma") == "[REDACTED]"
    assert partial_mask("9876543210") == "********10"
    h1 = non_reversible_hash("C100", salt="salt_a")
    h2 = non_reversible_hash("C100", salt="salt_b")
    assert h1 != h2
    assert h1 is not None
    assert h1.startswith("HASH_")

    vault = TokenVault(master_key=b"0" * 32)
    t_a1 = vault.tokenize("CUST001", tenant_id="tenant_a", column_name="customer_id")
    t_a2 = vault.tokenize("CUST001", tenant_id="tenant_a", column_name="customer_id")
    t_b = vault.tokenize("CUST001", tenant_id="tenant_b", column_name="customer_id")
    assert t_a1 == t_a2  # deterministic within tenant + column
    assert t_a1 != t_b  # isolated across tenants!
    assert t_a1 is not None

    # AI agent and non-admin roles cannot detokenize
    ai = Principal(
        user_id="bot", role="ai_agent", tenant_id="tenant_a", agent_id="bot", is_agent=True
    )
    with pytest.raises(VaultAccessDeniedError):
        vault.detokenize(t_a1, principal=ai, tenant_id="tenant_a", column_name="customer_id")

    analyst = Principal(user_id="ann", role="analyst", tenant_id="tenant_a")
    with pytest.raises(VaultAccessDeniedError):
        vault.detokenize(t_a1, principal=analyst, tenant_id="tenant_a", column_name="customer_id")

    # Cross-tenant admin denied
    other_admin = Principal(user_id="adm", role="admin", tenant_id="tenant_b")
    with pytest.raises(VaultAccessDeniedError):
        vault.detokenize(
            t_a1, principal=other_admin, tenant_id="tenant_a", column_name="customer_id"
        )

    # Same-tenant human admin allowed
    admin = Principal(user_id="adm", role="admin", tenant_id="tenant_a")
    assert (
        vault.detokenize(t_a1, principal=admin, tenant_id="tenant_a", column_name="customer_id")
        == "CUST001"
    )

    # Pipeline excludes BLOCK columns completely
    cfg = load_governance_config()
    df = pl.DataFrame(
        {
            "customer_id": ["CUST001"],
            "customer_name": ["Rahul Sharma"],
            "email": ["rahul@gmail.com"],
            "city": ["Pune"],
            "revenue": [500.0],
        }
    )
    cls_rep = classify_dataset(df, dataset_id="ds1", config=cfg)
    decision = PolicyEnforcementEngine(cfg).evaluate(
        AccessRequest(
            principal=Principal(
                user_id="bot",
                role="ai_agent",
                tenant_id="tenant_a",
                agent_id="bot",
                is_agent=True,
                dataset_grants=frozenset({"ds1"}),
            ),
            dataset_id="ds1",
            dataset_tenant_id="tenant_a",
            requested_columns=list(df.columns),
            purpose="analytics",
        ),
        cls_rep,
    )
    sanitized, summary = apply_sanitization(df, decision, tenant_id="tenant_a", vault=vault)
    assert "customer_name" not in sanitized.columns
    assert "email" not in sanitized.columns
    assert sanitized.get_column("customer_id")[0].startswith("TOK_")
    assert summary.records_processed == 1
    assert "Rahul Sharma" not in str(sanitized.to_dicts())
    assert "rahul@gmail.com" not in str(sanitized.to_dicts())
