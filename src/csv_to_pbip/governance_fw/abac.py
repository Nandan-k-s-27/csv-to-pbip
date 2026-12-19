"""Attribute-Based Access Control (ABAC) evaluator enforcing tenant, purpose, and clearance."""

from __future__ import annotations

from csv_to_pbip.governance_fw.models import (
    CLASSIFICATION_RANK,
    AccessRequest,
    ColumnClassification,
    PolicyAction,
)
from csv_to_pbip.governance_fw.policy_config import GovernanceConfig


def check_abac_request(config: GovernanceConfig, request: AccessRequest) -> tuple[bool, str]:
    """Evaluate request-level ABAC attributes (default deny on any mismatch)."""
    abac = config.abac
    p = request.principal

    if not p.user_id or not p.tenant_id:
        return False, "Missing authenticated user_id or tenant_id."
    if abac.require_tenant_match and p.tenant_id != request.dataset_tenant_id:
        return False, "Cross-tenant access denied."
    if request.purpose not in abac.allowed_purposes:
        return False, f"Purpose '{request.purpose}' is not permitted by ABAC policy."
    if abac.require_dataset_owner_or_grant:
        is_owner = bool(request.dataset_owner_id and p.user_id == request.dataset_owner_id)
        has_grant = request.dataset_id in p.dataset_grants or "*" in p.dataset_grants
        if not (is_owner or has_grant):
            return False, f"Principal '{p.user_id}' lacks dataset grant for '{request.dataset_id}'."
    if p.is_agent and not p.agent_id:
        return False, "AI agent principal must declare an agent_id."
    if request.request_reversible_mask and not abac.allow_reversible_masking:
        return False, "Reversible masking is forbidden by ABAC policy."
    return True, "ABAC request check passed."


def check_abac_column(
    config: GovernanceConfig,
    request: AccessRequest,
    col_class: ColumnClassification,
    action: PolicyAction,
) -> tuple[bool, str]:
    """Evaluate column-level ABAC clearance and uncertainty checks."""
    abac = config.abac
    p = request.principal
    if action == "BLOCK":
        return False, "Column blocked by policy."
    if action == "ALLOW" and CLASSIFICATION_RANK[col_class.classification] > CLASSIFICATION_RANK[p.clearance]:
        return (
            False,
            f"Column classification '{col_class.classification}' exceeds principal clearance '{p.clearance}'.",
        )
    if (
        action == "ALLOW"
        and abac.deny_on_uncertain_classification
        and col_class.needs_human_review
    ):
        return False, "Uncertain column classification requires human review before ALLOW."
    return True, "ABAC column check passed."
