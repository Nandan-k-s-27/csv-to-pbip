"""Tests for PolicyEnforcementEngine: RBAC, ABAC, default deny, missing class, fail-closed."""

from __future__ import annotations

import polars as pl

from csv_to_pbip.governance_fw import (
    AccessRequest,
    PolicyEnforcementEngine,
    Principal,
    classify_dataset,
    load_governance_config,
)


def _sample_df() -> pl.DataFrame:
    return pl.DataFrame(
        {
            "customer_id": ["C1", "C2"],
            "customer_name": ["Alice", "Bob"],
            "email": ["alice@x.com", "bob@x.com"],
            "phone_number": ["+91 98765 43210", "+91 91234 56789"],
            "city": ["Pune", "Delhi"],
            "revenue": [100.0, 200.0],
        }
    )


def test_policy_engine_blocks_email_phone_tokenizes_id_allows_metrics() -> None:
    cfg = load_governance_config()
    engine = PolicyEnforcementEngine(cfg)
    cls_rep = classify_dataset(_sample_df(), dataset_id="ds1", config=cfg)
    principal = Principal(
        user_id="agent_1",
        role="ai_agent",
        tenant_id="tenant_a",
        agent_id="agent_1",
        is_agent=True,
        dataset_grants=frozenset({"ds1"}),
    )
    decision = engine.evaluate(
        AccessRequest(
            principal=principal,
            dataset_id="ds1",
            dataset_tenant_id="tenant_a",
            requested_columns=[
                "customer_id",
                "customer_name",
                "email",
                "phone_number",
                "city",
                "revenue",
            ],
            purpose="analytics",
        ),
        cls_rep,
    )
    assert decision.allowed is True
    assert set(decision.approved_columns) == {"city", "revenue"}
    assert decision.tokenized_columns == ["customer_id"]
    assert set(decision.blocked_columns) == {"customer_name", "email", "phone_number"}


def test_policy_engine_default_deny_and_fail_closed() -> None:
    cfg = load_governance_config()
    engine = PolicyEnforcementEngine(cfg)
    cls_rep = classify_dataset(_sample_df(), dataset_id="ds1", config=cfg)

    # Unknown role denied
    d_role = engine.evaluate(
        AccessRequest(
            principal=Principal(
                user_id="u", role="hacker", tenant_id="t1", dataset_grants=frozenset({"ds1"})
            ),
            dataset_id="ds1",
            dataset_tenant_id="t1",
            requested_columns=["city"],
            purpose="analytics",
        ),
        cls_rep,
    )
    assert d_role.allowed is False

    # Missing classification column blocked
    d_miss = engine.evaluate(
        AccessRequest(
            principal=Principal(
                user_id="u", role="analyst", tenant_id="t1", dataset_grants=frozenset({"ds1"})
            ),
            dataset_id="ds1",
            dataset_tenant_id="t1",
            requested_columns=["unclassified_col"],
            purpose="analytics",
        ),
        cls_rep,
    )
    assert d_miss.allowed is False
    assert d_miss.blocked_columns == ["unclassified_col"]

    # Wildcard rejected
    d_star = engine.evaluate(
        AccessRequest(
            principal=Principal(
                user_id="u", role="analyst", tenant_id="t1", dataset_grants=frozenset({"ds1"})
            ),
            dataset_id="ds1",
            dataset_tenant_id="t1",
            requested_columns=["*"],
            purpose="analytics",
        ),
        cls_rep,
    )
    assert d_star.allowed is False

    # Disallowed purpose denied
    d_purp = engine.evaluate(
        AccessRequest(
            principal=Principal(
                user_id="u", role="analyst", tenant_id="t1", dataset_grants=frozenset({"ds1"})
            ),
            dataset_id="ds1",
            dataset_tenant_id="t1",
            requested_columns=["city"],
            purpose="sell_to_third_party",
        ),
        cls_rep,
    )
    assert d_purp.allowed is False

    # Reversible masking denied by ABAC
    d_rev = engine.evaluate(
        AccessRequest(
            principal=Principal(
                user_id="u", role="admin", tenant_id="t1", dataset_grants=frozenset({"ds1"})
            ),
            dataset_id="ds1",
            dataset_tenant_id="t1",
            requested_columns=["city"],
            purpose="analytics",
            request_reversible_mask=True,
        ),
        cls_rep,
    )
    assert d_rev.allowed is False

    # NOT_FULLY_SCANNED dataset denied
    partial_cls = cls_rep.model_copy(update={"scan_status": "NOT_FULLY_SCANNED"})
    d_partial = engine.evaluate(
        AccessRequest(
            principal=Principal(
                user_id="u", role="analyst", tenant_id="t1", dataset_grants=frozenset({"ds1"})
            ),
            dataset_id="ds1",
            dataset_tenant_id="t1",
            requested_columns=["city"],
            purpose="analytics",
        ),
        partial_cls,
    )
    assert d_partial.allowed is False

    # Simulated policy exception fails closed
    bad_engine = PolicyEnforcementEngine(cfg)
    bad_engine.config = None  # type: ignore[assignment]
    d_err = bad_engine.evaluate(
        AccessRequest(
            principal=Principal(
                user_id="u", role="analyst", tenant_id="t1", dataset_grants=frozenset({"ds1"})
            ),
            dataset_id="ds1",
            dataset_tenant_id="t1",
            requested_columns=["city"],
            purpose="analytics",
        ),
        cls_rep,
    )
    assert d_err.allowed is False
    assert "failed closed" in d_err.reason
