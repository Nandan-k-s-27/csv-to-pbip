"""AST-validated read-only DuckDB query execution over tenant-isolated sanitized views."""

from __future__ import annotations

import json
import time
from typing import Any

import duckdb

from csv_to_pbip.audit.access_logger import AccessLogger, AuditEvent
from csv_to_pbip.audit.violation_logger import log_security_violation
from csv_to_pbip.data_access.approved_data_service import ApprovedDataService
from csv_to_pbip.governance_fw.models import Principal
from csv_to_pbip.governance_fw.policy_config import QuerySecurityConfig
from csv_to_pbip.security.query_validator import validate_sql_query
from csv_to_pbip.security.tool_permissions import enforce_tool_permission


class ApprovedQueryService:
    """Executes model/user SQL strictly over an isolated, external-access-disabled DuckDB view."""

    def __init__(
        self,
        data_service: ApprovedDataService,
        audit_logger: AccessLogger,
        *,
        query_config: QuerySecurityConfig | None = None,
    ) -> None:
        self._data_service = data_service
        self._audit = audit_logger
        self._config = query_config or QuerySecurityConfig()

    def execute_approved_query(
        self,
        principal: Principal,
        dataset_id: str,
        sql: str,
        *,
        purpose: str = "analytics",
        session_id: str = "",
    ) -> list[dict[str, Any]]:
        """AST-validate and run read-only SQL against ONLY the sanitized tenant view `approved_data`."""
        enforce_tool_permission(self._data_service._policy.config, principal, "execute_approved_query")
        sanitized_df, approved_map, decision, file_hash = (
            self._data_service.get_sanitized_view_for_query(
                principal,
                dataset_id,
                purpose=purpose,
                session_id=session_id,
            )
        )
        validation = validate_sql_query(
            sql,
            approved_columns_by_table=approved_map,
            config=self._config,
        )
        if not validation.valid:
            log_security_violation(
                self._audit,
                violation_type="blocked_sql_query",
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                session_id=session_id,
                dataset_id=dataset_id,
                source_file_hash=file_hash,
                requested_columns=validation.referenced_columns,
                blocked_columns=decision.blocked_columns,
                policy_version=decision.policy_version,
            )
            raise PermissionError(f"SQL query rejected: {'; '.join(validation.errors)}")

        con = duckdb.connect(":memory:")
        try:
            # Lock down external file/network access inside DuckDB completely
            con.execute("SET enable_external_access = false")
            con.register("_sanitized_src", sanitized_df.to_arrow())
            con.execute("CREATE TEMP VIEW approved_data AS SELECT * FROM _sanitized_src")
            t0 = time.monotonic()
            cursor = con.execute(
                f"SELECT * FROM ({sql.strip().rstrip(';')}) AS _q LIMIT {self._config.max_result_rows}"
            )
            col_names = [desc[0] for desc in (cursor.description or [])]
            fetched = cursor.fetchall()
            if time.monotonic() - t0 > self._config.execution_timeout_seconds:
                raise TimeoutError("SQL query exceeded execution timeout.")
        finally:
            con.close()

        rows: list[dict[str, Any]] = [
            dict(zip(col_names, row, strict=True)) for row in fetched
        ]
        while rows and len(json.dumps(rows, default=str).encode("utf-8")) > self._config.max_result_bytes:
            rows = rows[: max(1, len(rows) // 2)] if len(rows) > 1 else []

        self._audit.log(
            AuditEvent(
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.agent_id,
                session_id=session_id,
                dataset_id=dataset_id,
                source_file_hash=file_hash,
                requested_columns=validation.referenced_columns,
                approved_columns=decision.approved_columns,
                masked_columns=decision.masked_columns,
                tokenized_columns=decision.tokenized_columns,
                blocked_columns=decision.blocked_columns,
                policy_version=decision.policy_version,
                authorization_decision="ALLOW",
                processed_records=len(rows),
                transmitted_to_model=principal.is_agent,
            )
        )
        return rows
