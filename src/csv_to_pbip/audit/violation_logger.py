"""Security violation event helper writing to the tamper-evident AccessLogger."""

from __future__ import annotations

from csv_to_pbip.audit.access_logger import AccessLogger, AuditEvent


def log_security_violation(
    logger: AccessLogger,
    *,
    violation_type: str,
    severity: str = "HIGH",
    user_id: str = "",
    tenant_id: str = "",
    agent_id: str | None = None,
    session_id: str = "",
    dataset_id: str = "",
    source_file_hash: str = "",
    requested_columns: list[str] | None = None,
    blocked_columns: list[str] | None = None,
    policy_version: str = "",
    output_validation_result: str = "NOT_APPLICABLE",
) -> AuditEvent:
    """Record a security violation without ever storing raw PII or secret values."""
    return logger.log(
        AuditEvent(
            event_type="security_violation",
            severity=severity,
            user_id=user_id,
            tenant_id=tenant_id,
            agent_id=agent_id,
            session_id=session_id,
            dataset_id=dataset_id,
            source_file_hash=source_file_hash,
            requested_columns=list(requested_columns or []),
            blocked_columns=list(blocked_columns or []),
            policy_version=policy_version,
            authorization_decision="DENY",
            transmitted_to_model=False,
            output_validation_result=output_validation_result,
            security_violation_type=violation_type,
            resolution_status="blocked",
        )
    )
