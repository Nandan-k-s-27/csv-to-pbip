"""Zero-trust Sanitized Data Access Layer — the ONLY interface exposed to the AI agent."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import polars as pl

from csv_to_pbip.audit.access_logger import AccessLogger, AuditEvent
from csv_to_pbip.audit.violation_logger import log_security_violation
from csv_to_pbip.data_access.tenant_isolation import enforce_tenant_row_filter
from csv_to_pbip.governance_fw.models import (
    AccessRequest,
    DatasetClassificationReport,
    PolicyDecision,
    Principal,
)
from csv_to_pbip.governance_fw.policy_config import GovernanceConfig
from csv_to_pbip.governance_fw.policy_engine import PolicyEnforcementEngine
from csv_to_pbip.governance_fw.presidio_engine import PresidioEngine
from csv_to_pbip.sanitization.sanitization_pipeline import apply_sanitization
from csv_to_pbip.sanitization.tokenization import TokenVault
from csv_to_pbip.security.input_validator import validate_requested_columns
from csv_to_pbip.security.tool_permissions import enforce_tool_permission


def truncate_rows_to_byte_budget(
    rows: list[dict[str, Any]],
    max_bytes: int,
) -> list[dict[str, Any]]:
    """Truncate serialized JSON row list until it fits within max_bytes."""
    result = rows
    while result and len(json.dumps(result, default=str).encode("utf-8")) > max_bytes:
        result = result[: max(1, len(result) // 2)] if len(result) > 1 else []
    return result


@dataclass
class _RegisteredDataset:
    dataset_id: str
    tenant_id: str
    owner_id: str
    source_sha256: str
    df: pl.DataFrame
    classification: DatasetClassificationReport
    tenant_column: str | None = "tenant_id"


class ApprovedDataService:
    """Controlled backend data gateway enforcing RBAC, ABAC, tenant isolation, and sanitization.

    The AI agent never receives source file paths, raw DataFrames, or TokenVault references.
    """

    def __init__(
        self,
        *,
        policy_engine: PolicyEnforcementEngine,
        audit_logger: AccessLogger,
        token_vault: TokenVault | None = None,
        presidio: PresidioEngine | None = None,
        max_rows_limit: int = 500,
        max_bytes_limit: int = 524_288,
    ) -> None:
        self._policy = policy_engine
        self._audit = audit_logger
        self._vault = token_vault if token_vault is not None else TokenVault()
        self._presidio = presidio if presidio is not None else PresidioEngine()
        self._max_rows = max_rows_limit
        self._max_bytes = max_bytes_limit
        self._datasets: dict[str, _RegisteredDataset] = {}

    @property
    def policy_config(self) -> GovernanceConfig:
        """Expose read-only governance config for companion query enforcement."""
        return self._policy.config

    def register_dataset(
        self,
        *,
        dataset_id: str,
        tenant_id: str,
        owner_id: str,
        source_sha256: str,
        df: pl.DataFrame,
        classification: DatasetClassificationReport,
        tenant_column: str | None = "tenant_id",
    ) -> None:
        """Register an ingested dataset privately inside the backend boundary."""
        self._datasets[dataset_id] = _RegisteredDataset(
            dataset_id=dataset_id,
            tenant_id=tenant_id,
            owner_id=owner_id,
            source_sha256=source_sha256,
            df=df,
            classification=classification,
            tenant_column=tenant_column,
        )

    def _get_dataset_checked(self, dataset_id: str, principal: Principal) -> _RegisteredDataset:
        ds = self._datasets.get(dataset_id)
        if ds is None:
            raise KeyError(f"Dataset '{dataset_id}' not found.")
        if ds.tenant_id != principal.tenant_id:
            log_security_violation(
                self._audit,
                violation_type="cross_tenant_access",
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                dataset_id=dataset_id,
                source_file_hash=ds.source_sha256,
                policy_version=self._policy.policy_version,
            )
            raise PermissionError("Cross-tenant dataset access denied.")
        return ds

    def _evaluate_columns(
        self,
        ds: _RegisteredDataset,
        principal: Principal,
        columns: list[str],
        purpose: str,
        session_id: str = "",
    ) -> PolicyDecision:
        req = AccessRequest(
            principal=principal,
            dataset_id=ds.dataset_id,
            dataset_tenant_id=ds.tenant_id,
            dataset_owner_id=ds.owner_id,
            requested_columns=columns,
            purpose=purpose,
            session_id=session_id,
        )
        return self._policy.evaluate(req, ds.classification)

    def _build_dataset_schema_internal(
        self,
        principal: Principal,
        dataset_id: str,
        *,
        purpose: str = "analytics",
        session_id: str = "",
    ) -> dict[str, Any]:
        ds = self._get_dataset_checked(dataset_id, principal)
        all_cols = list(ds.classification.columns)
        decision = self._evaluate_columns(ds, principal, all_cols, purpose, session_id)
        visible_cols = [
            *decision.approved_columns,
            *decision.masked_columns,
            *decision.tokenized_columns,
            *decision.hashed_columns,
            *decision.redacted_columns,
        ]
        self._audit.log(
            AuditEvent(
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                session_id=session_id,
                dataset_id=dataset_id,
                source_file_hash=ds.source_sha256,
                requested_columns=all_cols,
                approved_columns=decision.approved_columns,
                masked_columns=decision.masked_columns,
                tokenized_columns=decision.tokenized_columns,
                blocked_columns=decision.blocked_columns,
                policy_version=decision.policy_version,
                authorization_decision="ALLOW" if decision.allowed else "DENY",
                transmitted_to_model=principal.is_agent,
            )
        )
        return {
            "dataset_id": dataset_id,
            "policy_version": decision.policy_version,
            "scan_status": ds.classification.scan_status,
            "columns": {
                c: {
                    "classification": ds.classification.columns[c].classification,
                    "action": decision.column_decisions[c].action,
                    "dtype": str(ds.df.schema[c]),
                }
                for c in visible_cols
                if c in ds.df.columns
            },
        }

    def get_dataset_schema(
        self,
        principal: Principal,
        dataset_id: str,
        *,
        purpose: str = "analytics",
        session_id: str = "",
    ) -> dict[str, Any]:
        """Return only approved/sanitizable column metadata (never raw values or file paths)."""
        enforce_tool_permission(self._policy.config, principal, "get_dataset_schema")
        return self._build_dataset_schema_internal(
            principal, dataset_id, purpose=purpose, session_id=session_id
        )

    def get_approved_columns(
        self,
        principal: Principal,
        dataset_id: str,
        *,
        purpose: str = "analytics",
        session_id: str = "",
    ) -> list[str]:
        """Return list of columns permitted under ALLOW/MASK/TOKENIZE/HASH/REDACT."""
        enforce_tool_permission(self._policy.config, principal, "get_approved_columns")
        schema = self._build_dataset_schema_internal(
            principal, dataset_id, purpose=purpose, session_id=session_id
        )
        return sorted(schema["columns"])

    def get_sanitized_data(
        self,
        principal: Principal,
        dataset_id: str,
        columns: list[str],
        *,
        purpose: str = "analytics",
        limit: int = 100,
        offset: int = 0,
        session_id: str = "",
    ) -> tuple[list[dict[str, Any]], PolicyDecision]:
        """Return tenant-isolated, policy-sanitized rows respecting pagination and size limits."""
        enforce_tool_permission(self._policy.config, principal, "get_sanitized_data")
        ds = self._get_dataset_checked(dataset_id, principal)
        try:
            clean_cols = validate_requested_columns(columns)
        except ValueError as exc:
            log_security_violation(
                self._audit,
                violation_type="invalid_column_request",
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                dataset_id=dataset_id,
                source_file_hash=ds.source_sha256,
                requested_columns=columns,
                policy_version=self._policy.policy_version,
            )
            raise PermissionError(str(exc)) from exc

        decision = self._evaluate_columns(ds, principal, clean_cols, purpose, session_id)
        if not decision.allowed or decision.blocked_columns:
            log_security_violation(
                self._audit,
                violation_type="unauthorized_column_access",
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                session_id=session_id,
                dataset_id=dataset_id,
                source_file_hash=ds.source_sha256,
                requested_columns=clean_cols,
                blocked_columns=decision.blocked_columns,
                policy_version=decision.policy_version,
            )
            if not decision.allowed:
                raise PermissionError(decision.reason)

        bounded_limit = max(1, min(limit, self._max_rows))
        bounded_offset = max(0, offset)
        tenant_df = enforce_tenant_row_filter(
            ds.df,
            dataset_tenant_id=ds.tenant_id,
            principal_tenant_id=principal.tenant_id,
            tenant_column=ds.tenant_column,
        )
        sliced = tenant_df.slice(bounded_offset, bounded_limit)
        sanitized_df, summary = apply_sanitization(
            sliced,
            decision,
            tenant_id=principal.tenant_id,
            vault=self._vault,
            presidio=self._presidio,
        )
        rows = truncate_rows_to_byte_budget(sanitized_df.to_dicts(), self._max_bytes)

        self._audit.log(
            AuditEvent(
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                session_id=session_id,
                dataset_id=dataset_id,
                source_file_hash=ds.source_sha256,
                requested_columns=clean_cols,
                approved_columns=decision.approved_columns,
                masked_columns=decision.masked_columns,
                tokenized_columns=decision.tokenized_columns,
                blocked_columns=decision.blocked_columns,
                policy_version=decision.policy_version,
                authorization_decision="ALLOW",
                processed_records=len(rows),
                masked_records=summary.masked_cells_count,
                blocked_records=max(0, tenant_df.height - len(rows)),
                transmitted_to_model=principal.is_agent,
            )
        )
        return rows, decision

    def get_aggregated_metrics(
        self,
        principal: Principal,
        dataset_id: str,
        metric_column: str,
        *,
        group_by_column: str | None = None,
        purpose: str = "analytics",
        session_id: str = "",
    ) -> list[dict[str, Any]]:
        """Compute count/sum/avg strictly on authorized numeric ALLOW columns."""
        enforce_tool_permission(self._policy.config, principal, "get_aggregated_metrics")
        ds = self._get_dataset_checked(dataset_id, principal)
        try:
            req_cols = validate_requested_columns(
                [metric_column] + ([group_by_column] if group_by_column else [])
            )
        except ValueError as exc:
            raise PermissionError(str(exc)) from exc
        decision = self._evaluate_columns(ds, principal, req_cols, purpose, session_id)
        if metric_column not in decision.approved_columns or (
            group_by_column and group_by_column not in decision.approved_columns
        ):
            log_security_violation(
                self._audit,
                violation_type="unauthorized_aggregation",
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                session_id=session_id,
                dataset_id=dataset_id,
                source_file_hash=ds.source_sha256,
                requested_columns=req_cols,
                blocked_columns=decision.blocked_columns,
                policy_version=decision.policy_version,
            )
            raise PermissionError("Requested metric or group-by column is not ALLOW-approved.")

        tenant_df = enforce_tenant_row_filter(
            ds.df,
            dataset_tenant_id=ds.tenant_id,
            principal_tenant_id=principal.tenant_id,
            tenant_column=ds.tenant_column,
        )
        if not tenant_df.schema[metric_column].is_numeric():
            raise ValueError(f"Metric column '{metric_column}' must be numeric.")
        aggs = [
            pl.len().alias("row_count"),
            pl.col(metric_column).sum().alias("sum_value"),
            pl.col(metric_column).mean().alias("avg_value"),
        ]
        result = (
            tenant_df.group_by(group_by_column).agg(aggs).head(self._max_rows)
            if group_by_column
            else tenant_df.select(aggs)
        )
        rows = result.to_dicts()
        self._audit.log(
            AuditEvent(
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                session_id=session_id,
                dataset_id=dataset_id,
                source_file_hash=ds.source_sha256,
                requested_columns=req_cols,
                approved_columns=decision.approved_columns,
                policy_version=decision.policy_version,
                authorization_decision="ALLOW",
                processed_records=tenant_df.height,
                transmitted_to_model=principal.is_agent,
            )
        )
        return rows

    def get_sanitized_view_for_query(
        self,
        principal: Principal,
        dataset_id: str,
        *,
        purpose: str = "analytics",
        session_id: str = "",
    ) -> tuple[pl.DataFrame, dict[str, set[str]], PolicyDecision, str]:
        """Internal helper supplying a tenant-filtered, sanitized frame to ApprovedQueryService."""
        ds = self._get_dataset_checked(dataset_id, principal)
        all_cols = list(ds.classification.columns)
        decision = self._evaluate_columns(ds, principal, all_cols, purpose, session_id)
        if not decision.allowed:
            raise PermissionError(decision.reason)
        tenant_df = enforce_tenant_row_filter(
            ds.df,
            dataset_tenant_id=ds.tenant_id,
            principal_tenant_id=principal.tenant_id,
            tenant_column=ds.tenant_column,
        )
        sanitized_df, _ = apply_sanitization(
            tenant_df,
            decision,
            tenant_id=principal.tenant_id,
            vault=self._vault,
            presidio=self._presidio,
        )
        return (
            sanitized_df,
            {"approved_data": set(sanitized_df.columns)},
            decision,
            ds.source_sha256,
        )
