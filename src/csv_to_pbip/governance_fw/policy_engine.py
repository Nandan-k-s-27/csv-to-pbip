"""Independent backend PolicyEnforcementEngine (default deny, fail-closed, versioned)."""

from __future__ import annotations

from csv_to_pbip.governance_fw.access_control import authorize_column, authorize_request
from csv_to_pbip.governance_fw.models import (
    AccessRequest,
    ColumnPolicyDecision,
    DatasetClassificationReport,
    PolicyAction,
    PolicyDecision,
)
from csv_to_pbip.governance_fw.policy_config import GovernanceConfig, load_governance_config


class PolicyEnforcementEngine:
    """Deterministic policy engine operating strictly outside the LLM."""

    def __init__(self, config: GovernanceConfig | None = None) -> None:
        self.config = config if config is not None else load_governance_config()

    @property
    def policy_version(self) -> str:
        return self.config.policy_version

    @property
    def policy_hash(self) -> str:
        return self.config.policy_hash

    def _resolve_action(
        self,
        column_name: str,
        classification_report: DatasetClassificationReport,
        tenant_id: str,
    ) -> PolicyAction:
        low = column_name.lower()
        tenant_ov = self.config.tenant_overrides.get(tenant_id)
        if tenant_ov is not None and low in tenant_ov.column_policies:
            return tenant_ov.column_policies[low]
        if low in self.config.column_policies:
            return self.config.column_policies[low]
        col_cls = classification_report.columns.get(column_name)
        if col_cls is None:
            # Missing classification fails closed to BLOCK
            return "BLOCK"
        if col_cls.classification in self.config.classification_defaults:
            return self.config.classification_defaults[col_cls.classification]
        if tenant_ov is not None and tenant_ov.default_action is not None:
            return tenant_ov.default_action
        return self.config.default_action

    def evaluate(
        self,
        request: AccessRequest,
        classification_report: DatasetClassificationReport,
    ) -> PolicyDecision:
        """Evaluate every requested column independently; fail closed on any error."""
        try:
            if classification_report.scan_status != "FULLY_SCANNED":
                return PolicyDecision(
                    allowed=False,
                    policy_version=self.policy_version,
                    policy_hash=self.policy_hash,
                    reason="Dataset was NOT FULLY SCANNED; access denied until complete scan.",
                    blocked_columns=list(request.requested_columns),
                )

            req_ok, req_reason = authorize_request(self.config, request)
            if not req_ok:
                return PolicyDecision(
                    allowed=False,
                    policy_version=self.policy_version,
                    policy_hash=self.policy_hash,
                    reason=req_reason,
                    blocked_columns=list(request.requested_columns),
                )

            if any(c.strip() == "*" for c in request.requested_columns):
                return PolicyDecision(
                    allowed=False,
                    policy_version=self.policy_version,
                    policy_hash=self.policy_hash,
                    reason="Wildcard column access ('*') is forbidden.",
                    blocked_columns=list(request.requested_columns),
                )

            approved: list[str] = []
            masked: list[str] = []
            tokenized: list[str] = []
            hashed: list[str] = []
            redacted: list[str] = []
            blocked: list[str] = []
            col_decisions: dict[str, ColumnPolicyDecision] = {}

            for col in dict.fromkeys(request.requested_columns):
                col_class = classification_report.columns.get(col)
                if col_class is None:
                    blocked.append(col)
                    col_decisions[col] = ColumnPolicyDecision(
                        column_name=col,
                        classification="HIGHLY_SENSITIVE",
                        action="BLOCK",
                        allowed=False,
                        reason="Missing classification (default deny).",
                    )
                    continue

                action = self._resolve_action(
                    col, classification_report, request.principal.tenant_id
                )
                if action == "BLOCK":
                    blocked.append(col)
                    col_decisions[col] = ColumnPolicyDecision(
                        column_name=col,
                        classification=col_class.classification,
                        action="BLOCK",
                        allowed=False,
                        reason="Blocked by column/classification policy.",
                        needs_human_review=col_class.needs_human_review,
                    )
                    continue

                col_ok, col_reason = authorize_column(self.config, request, col_class, action)
                if not col_ok:
                    # If direct ALLOW failed due to uncertainty/clearance, degrade safely to BLOCK
                    blocked.append(col)
                    col_decisions[col] = ColumnPolicyDecision(
                        column_name=col,
                        classification=col_class.classification,
                        action="BLOCK",
                        allowed=False,
                        reason=col_reason,
                        needs_human_review=col_class.needs_human_review,
                    )
                    continue

                col_decisions[col] = ColumnPolicyDecision(
                    column_name=col,
                    classification=col_class.classification,
                    action=action,
                    allowed=True,
                    reason=col_reason,
                    needs_human_review=col_class.needs_human_review,
                )
                if action == "ALLOW":
                    approved.append(col)
                elif action == "MASK":
                    masked.append(col)
                elif action == "TOKENIZE":
                    tokenized.append(col)
                elif action == "HASH":
                    hashed.append(col)
                elif action == "REDACT":
                    redacted.append(col)

            any_allowed = bool(approved or masked or tokenized or hashed or redacted)
            return PolicyDecision(
                allowed=any_allowed,
                policy_version=self.policy_version,
                policy_hash=self.policy_hash,
                reason="Policy evaluated." if any_allowed else "All requested columns denied.",
                approved_columns=approved,
                masked_columns=masked,
                tokenized_columns=tokenized,
                hashed_columns=hashed,
                redacted_columns=redacted,
                blocked_columns=blocked,
                column_decisions=col_decisions,
            )
        except Exception as exc:
            # Fail closed on any policy evaluation exception without trusting broken config props
            try:
                raw_ver = (
                    getattr(self.config, "policy_version", None)
                    if self.config is not None
                    else None
                )
                safe_ver = raw_ver if isinstance(raw_ver, str) else "unavailable"
            except Exception:
                safe_ver = "unavailable"
            try:
                raw_hash = self.config.policy_hash if self.config is not None else None
                safe_hash = raw_hash if isinstance(raw_hash, str) else "unavailable"
            except Exception:
                safe_hash = "unavailable"
            return PolicyDecision(
                allowed=False,
                policy_version=safe_ver,
                policy_hash=safe_hash,
                reason=f"Policy evaluation failed closed ({type(exc).__name__}).",
                blocked_columns=list(dict.fromkeys(request.requested_columns)),
            )
