"""Least-privilege tool authorization guard enforced strictly outside the LLM."""

from __future__ import annotations

from csv_to_pbip.governance_fw.models import Principal
from csv_to_pbip.governance_fw.policy_config import GovernanceConfig
from csv_to_pbip.governance_fw.rbac import is_tool_allowed_for_role


class ToolPermissionDeniedError(PermissionError):
    """Raised when an agent or user attempts to call an unauthorized tool."""


def enforce_tool_permission(
    config: GovernanceConfig,
    principal: Principal,
    tool_name: str,
) -> None:
    """Enforce least-privilege RBAC allow-list before executing any tool."""
    allowed, reason = is_tool_allowed_for_role(config, principal, tool_name)
    if not allowed:
        raise ToolPermissionDeniedError(
            f"Tool '{tool_name}' denied for principal '{principal.user_id}': {reason}"
        )
