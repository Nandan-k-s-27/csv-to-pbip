"""Combined RBAC + ABAC access control evaluator (fail-closed, default deny)."""

from __future__ import annotations

from csv_to_pbip.governance_fw.abac import check_abac_column, check_abac_request
from csv_to_pbip.governance_fw.models import (
    AccessRequest,
    ColumnClassification,
    PolicyAction,
)
from csv_to_pbip.governance_fw.policy_config import GovernanceConfig
from csv_to_pbip.governance_fw.rbac import check_rbac_column_access


def authorize_request(config: GovernanceConfig, request: AccessRequest) -> tuple[bool, str]:
    """Authorize request-level access via ABAC + role existence (fail-closed)."""
    if request.principal.role not in config.roles:
        return False, f"Unknown role '{request.principal.role}' (default deny)."
    return check_abac_request(config, request)


def authorize_column(
    config: GovernanceConfig,
    request: AccessRequest,
    col_class: ColumnClassification,
    action: PolicyAction,
) -> tuple[bool, str]:
    """Authorize a single column action using both RBAC and ABAC."""
    rbac_ok, rbac_reason = check_rbac_column_access(
        config,
        request.principal,
        classification=col_class.classification,
        action=action,
    )
    if not rbac_ok:
        return False, rbac_reason
    return check_abac_column(config, request, col_class, action)
