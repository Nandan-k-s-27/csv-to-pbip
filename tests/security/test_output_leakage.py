"""Tests for post-LLM output security scanning, tamper-evident audit chains, and CLI govern/audit."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import polars as pl
from typer.testing import CliRunner

from csv_to_pbip.agent import GovernedAgentTools, SecureDataAgent
from csv_to_pbip.audit import AccessLogger, build_governance_report, verify_audit_chain
from csv_to_pbip.cli import app
from csv_to_pbip.data_access import ApprovedDataService, ApprovedQueryService
from csv_to_pbip.governance_fw import (
    PolicyEnforcementEngine,
    Principal,
    classify_dataset,
    load_governance_config,
)
from csv_to_pbip.security import scan_output_payload

runner = CliRunner()


def test_output_scanner_blocks_pii_secrets_values_and_cross_tenant() -> None:
    res = scan_output_payload(
        "Email is alice@secret.com, PAN ABCDE1234F, tenant_b data, Rahul Sharma",
        forbidden_values=frozenset({"Rahul Sharma"}),
        other_tenant_ids=frozenset({"tenant_b"}),
    )
    assert res.passed is False
    assert "entity:EMAIL_ADDRESS" in res.violation_rules
    assert "entity:INDIA_PAN" in res.violation_rules
    assert "blocked_value_leak" in res.violation_rules
    assert "cross_tenant_leak" in res.violation_rules
    assert res.safe_message is not None
    assert "alice@secret.com" not in res.safe_message
    assert "ABCDE1234F" not in res.safe_message
    assert "Rahul Sharma" not in res.safe_message

    assert scan_output_payload({"city": "Pune", "total_revenue": 500.0}).passed is True


def test_secure_agent_blocks_leaky_llm_response_and_tampered_audit_detected(tmp_path: Path) -> None:
    class _LeakyLLM:
        def complete(self, **kwargs: object) -> object:
            return SimpleNamespace(content="Here is leaked email: victim@client.org")

    cfg = load_governance_config()
    log_path = tmp_path / "audit.jsonl"
    logger = AccessLogger(log_path)
    svc = ApprovedDataService(policy_engine=PolicyEnforcementEngine(cfg), audit_logger=logger)
    qsvc = ApprovedQueryService(svc, logger)
    df = pl.DataFrame({"city": ["Pune"], "revenue": [100.0]})
    svc.register_dataset(
        dataset_id="ds1",
        tenant_id="t1",
        owner_id="bot",
        source_sha256="h1",
        df=df,
        classification=classify_dataset(df, dataset_id="ds1", config=cfg),
    )
    principal = Principal(
        user_id="bot",
        role="ai_agent",
        tenant_id="t1",
        agent_id="bot",
        is_agent=True,
        dataset_grants=frozenset({"ds1"}),
    )
    agent = SecureDataAgent(
        tools=GovernedAgentTools(svc, qsvc, principal),
        llm_client=_LeakyLLM(),
        audit_logger=logger,
        principal=principal,
    )
    resp = agent.answer_question(
        dataset_id="ds1",
        question="Summarize revenue by city",
        requested_columns=["city", "revenue"],
    )
    assert resp.approved is False
    assert "victim@client.org" not in resp.content

    # Raw PII must never appear inside audit log
    raw_log = log_path.read_text(encoding="utf-8")
    assert "victim@client.org" not in raw_log

    ok, count, _ = verify_audit_chain(log_path)
    assert ok is True
    assert count >= 2

    report = build_governance_report(log_path)
    assert report.output_validation_failures == 1
    assert report.policy_violations >= 1

    # Tamper with one audit line and verify chain breaks
    lines = raw_log.splitlines()
    tampered = json.loads(lines[0])
    tampered["user_id"] = "spoofed_admin"
    lines[0] = json.dumps(tampered)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok_after, _, msg_after = verify_audit_chain(log_path)
    assert ok_after is False
    assert "Tampered" in msg_after or "mismatch" in msg_after


def test_cli_govern_and_audit_end_to_end(tmp_path: Path) -> None:
    csv_path = tmp_path / "client.csv"
    csv_path.write_text(
        "customer_id,customer_name,email,aadhaar_number,city,revenue\n"
        "C1,Aarav,aarav@example.com,2345 6789 0123,Pune,120.5\n"
        "C2,Meera,meera@example.com,3456 7890 1234,Delhi,250.0\n",
        encoding="utf-8",
    )
    log_path = tmp_path / "cli_audit.jsonl"
    res_gov = runner.invoke(
        app,
        [
            "govern",
            str(csv_path),
            "--tenant",
            "t1",
            "--user",
            "alice",
            "--role",
            "analyst",
            "--log",
            str(log_path),
        ],
    )
    assert res_gov.exit_code == 0, res_gov.output
    data = json.loads(res_gov.output)
    assert data["scan_status"] == "FULLY_SCANNED"
    assert "email" in data["policy_decision"]["blocked_columns"]
    assert "aadhaar_number" in data["policy_decision"]["blocked_columns"]
    assert "customer_id" in data["policy_decision"]["tokenized_columns"]
    assert "aarav@example.com" not in res_gov.output
    assert "2345 6789 0123" not in res_gov.output

    res_aud = runner.invoke(app, ["audit", "--log", str(log_path), "--format", "json"])
    assert res_aud.exit_code == 0, res_aud.output
    aud_data = json.loads(res_aud.output)
    assert aud_data["chain_valid"] is True
    assert aud_data["total_events"] == 1
