"""Role-Based Access Control (RBAC) evaluator with default deny."""

from __future__ import annotations

from csv_to_pbip.governance_fw.models import (
    CLASSIFICATION_RANK,
    DataClassification,
    PolicyAction,
    Principal,
)
from csv_to_pbip.governance_fw.policy_config import GovernanceConfig, RolePolicy


def get_role_policy(config: GovernanceConfig, role: str) -> RolePolicy | None:
    """Return configured RolePolicy or None (unknown roles are denied)."""
    return config.roles.get(role)


def is_tool_allowed_for_role(
    config: GovernanceConfig, principal: Principal, tool_name: str
) -> tuple[bool, str]:
    """Check whether principal's role grants least-privilege access to tool_name."""
    role_pol = get_role_policy(config, principal.role)
    if role_pol is None:
        return False, f"Unknown role '{principal.role}' (default deny)."
    if tool_name not in role_pol.allowed_tools:
        return False, f"Role '{principal.role}' is not authorized to invoke tool '{tool_name}'."
    return True, "Tool permitted by RBAC."


def check_rbac_column_access(
    config: GovernanceConfig,
    principal: Principal,
    *,
    classification: DataClassification,
    action: PolicyAction,
) -> tuple[bool, str]:
    """Evaluate RBAC role permissions for a column classification and policy action."""
    role_pol = get_role_policy(config, principal.role)
    if role_pol is None:
        return False, f"Unknown role '{principal.role}' (default deny)."
    if action == "BLOCK":
        return False, "Action is BLOCK by policy."
    if action not in role_pol.allowed_actions:
        return False, f"Role '{principal.role}' cannot perform action '{action}'."
    if (
        action == "ALLOW"
        and CLASSIFICATION_RANK[classification] > CLASSIFICATION_RANK[role_pol.max_classification]
    ):
        return (
            False,
            f"Classification '{classification}' exceeds role '{principal.role}' max '{role_pol.max_classification}'.",
        )
    return True, "RBAC check passed."
