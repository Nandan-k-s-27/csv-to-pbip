"""Real governance dashboard metrics computed strictly from tamper-evident JSONL audit logs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from csv_to_pbip.audit.access_logger import verify_audit_chain


class GovernanceMetricsReport(BaseModel):
    """Non-fabricated dashboard summary derived strictly from actual recorded audit events."""

    log_path: str
    chain_valid: bool
    chain_message: str
    total_events: int = 0
    datasets_seen: int = 0
    allowed_requests: int = 0
    masked_requests: int = 0
    blocked_requests: int = 0
    policy_violations: int = 0
    output_validation_failures: int = 0
    recent_violations: list[dict[str, Any]] = Field(default_factory=list)


def build_governance_report(
    log_path: Path = Path("audit/governance_events.jsonl"),
) -> GovernanceMetricsReport:
    """Aggregate real governance KPIs and verify hash-chain integrity."""
    chain_ok, _count, chain_msg = verify_audit_chain(log_path)
    if not log_path.is_file():
        return GovernanceMetricsReport(
            log_path=str(log_path),
            chain_valid=chain_ok,
            chain_message=chain_msg,
        )

    datasets: set[str] = set()
    total = 0
    allowed = 0
    masked = 0
    blocked = 0
    violations = 0
    output_failures = 0
    recent: list[dict[str, Any]] = []

    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            evt: dict[str, Any] = json.loads(line)
        except json.JSONDecodeError:
            continue
        total += 1
        ds_id = str(evt.get("dataset_id", "") or "")
        if ds_id:
            datasets.add(ds_id)
        decision = str(evt.get("authorization_decision", "") or "")
        if decision == "ALLOW":
            allowed += 1
        elif decision == "DENY":
            blocked += 1
        if evt.get("masked_columns") or evt.get("tokenized_columns") or int(evt.get("masked_records", 0)) > 0:
            masked += 1
        if evt.get("event_type") == "security_violation" or evt.get("security_violation_type"):
            violations += 1
            recent.append(
                {
                    "timestamp_utc": evt.get("timestamp_utc"),
                    "violation_type": evt.get("security_violation_type"),
                    "severity": evt.get("severity"),
                    "user_id": evt.get("user_id"),
                    "dataset_id": ds_id,
                    "resolution_status": evt.get("resolution_status"),
                }
            )
        if evt.get("output_validation_result") == "BLOCKED":
            output_failures += 1

    return GovernanceMetricsReport(
        log_path=str(log_path),
        chain_valid=chain_ok,
        chain_message=chain_msg,
        total_events=total,
        datasets_seen=len(datasets),
        allowed_requests=allowed,
        masked_requests=masked,
        blocked_requests=blocked,
        policy_violations=violations,
        output_validation_failures=output_failures,
        recent_violations=recent[-20:],
    )


def format_report_markdown(report: GovernanceMetricsReport) -> str:
    """Render a GovernanceMetricsReport as concise Markdown for CLI dashboard output."""
    lines = [
        "# AI Data Governance Audit Report",
        "",
        f"- **Audit Log:** `{report.log_path}`",
        f"- **Chain Integrity:** `{'VALID' if report.chain_valid else 'INVALID'}` ({report.chain_message})",
        f"- **Total Events:** {report.total_events}",
        f"- **Datasets Seen:** {report.datasets_seen}",
        f"- **Allowed Requests:** {report.allowed_requests}",
        f"- **Requests With Masking/Tokenization:** {report.masked_requests}",
        f"- **Blocked / Denied Requests:** {report.blocked_requests}",
        f"- **Security Violations:** {report.policy_violations}",
        f"- **Output Validation Failures:** {report.output_validation_failures}",
    ]
    if report.recent_violations:
        lines.extend(["", "## Recent Security Violations", ""])
        lines.append("| Timestamp (UTC) | Violation | Severity | User | Dataset | Status |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for v in report.recent_violations:
            lines.append(
                f"| {v['timestamp_utc']} | {v['violation_type']} | {v['severity']} | "
                f"{v['user_id']} | {v['dataset_id']} | {v['resolution_status']} |"
            )
    return "\n".join(lines) + "\n"
