"""Security, privacy, DLP firewall, and zero-knowledge governance tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import polars as pl
import pytest
from pydantic import BaseModel
from typer.testing import CliRunner

from csv_to_pbip.agents.analysis_agent import build_deterministic_analysis_json
from csv_to_pbip.agents.dax_agent import build_deterministic_measures_json
from csv_to_pbip.agents.llm_client import GeminiClient, LLMResponse, compute_prompt_hash
from csv_to_pbip.agents.model_agent import build_deterministic_model_json
from csv_to_pbip.agents.report_agent import build_deterministic_report_json
from csv_to_pbip.cli import app
from csv_to_pbip.governance import (
    GovernanceViolationError,
    enforce_outbound_dlp,
    scan_prompt_for_leaks,
)
from csv_to_pbip.ingest.pii import collect_pii_value_fingerprints, detect_pii
from csv_to_pbip.pipeline import run_pipeline
from csv_to_pbip.specs.analysis import AnalysisSpec
from csv_to_pbip.specs.measures import MeasureSetSpec
from csv_to_pbip.specs.model import ModelSpec
from csv_to_pbip.specs.profile import ProfileSpec

runner = CliRunner()


class _SpyLLMClient:
    """Deterministic spy LLM client that records every prompt ever transmitted."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[BaseModel],
        agent_name: str = "agent",
    ) -> LLMResponse:
        self.calls.append((agent_name, system_prompt, user_prompt))
        h = compute_prompt_hash(system_prompt, user_prompt)
        if agent_name == "analysis":
            raw = user_prompt.split("PROFILE_JSON:\n", 1)[1].split("\n\nPREVIOUS OUTPUT FAILED", 1)[
                0
            ]
            content = build_deterministic_analysis_json(
                ProfileSpec.model_validate_json(raw.strip())
            )
        elif agent_name == "model":
            a_raw = user_prompt.split("ANALYSIS_JSON:\n", 1)[1].split("\n\nPROFILE_JSON:\n", 1)[0]
            p_raw = user_prompt.split("\n\nPROFILE_JSON:\n", 1)[1].split(
                "\n\nPREVIOUS OUTPUT FAILED", 1
            )[0]
            content = build_deterministic_model_json(
                AnalysisSpec.model_validate_json(a_raw.strip()),
                ProfileSpec.model_validate_json(p_raw.strip()),
            )
        elif agent_name == "dax":
            a_raw = user_prompt.split("ANALYSIS_JSON:\n", 1)[1].split("\n\nMODEL_JSON:\n", 1)[0]
            m_raw = user_prompt.split("\n\nMODEL_JSON:\n", 1)[1].split(
                "\n\nPREVIOUS OUTPUT FAILED", 1
            )[0]
            content = build_deterministic_measures_json(
                AnalysisSpec.model_validate_json(a_raw.strip()),
                ModelSpec.model_validate_json(m_raw.strip()),
            )
        else:
            a_raw = user_prompt.split("ANALYSIS_JSON:\n", 1)[1].split("\n\nMODEL_JSON:\n", 1)[0]
            m_raw = user_prompt.split("\n\nMODEL_JSON:\n", 1)[1].split("\n\nMEASURES_JSON:\n", 1)[0]
            ms_raw = user_prompt.split("\n\nMEASURES_JSON:\n", 1)[1].split(
                "\n\nPREVIOUS OUTPUT FAILED", 1
            )[0]
            content = build_deterministic_report_json(
                AnalysisSpec.model_validate_json(a_raw.strip()),
                ModelSpec.model_validate_json(m_raw.strip()),
                MeasureSetSpec.model_validate_json(ms_raw.strip()),
            )
        return LLMResponse(
            content=content,
            input_tokens=10,
            output_tokens=10,
            cost_usd=0.0,
            model="spy-client",
            prompt_hash=h,
        )


def test_pii_detector_covers_enterprise_and_indian_patterns() -> None:
    assert detect_pii("client_name", ["Aarav Deshmukh", "Priya Nair"])[0] is True
    assert detect_pii("bank_account", ["001122334455"])[0] is True
    assert detect_pii("dob", ["1990-05-01"])[0] is True
    assert detect_pii("tax_ref", ["ABCDE1234F", "PQRSX5678Z"]) == (True, "value_pattern:india_pan")
    assert detect_pii("gov_ref", ["2345 6789 0123", "3456-7890-1234"]) == (
        True,
        "value_pattern:india_aadhaar",
    )
    assert detect_pii("us_ref", ["123-45-6789"]) == (True, "value_pattern:ssn")
    assert detect_pii("card_ref", ["4532 0151 1283 0366"]) == (True, "value_pattern:credit_card")
    assert detect_pii("mob", ["9876543210", "+91 9123456789"]) == (True, "value_pattern:phone")
    assert detect_pii("host", ["192.168.1.10", "10.0.0.5"]) == (True, "value_pattern:ipv4")

    # Non-PII business columns must not trigger false positives
    assert detect_pii("policy_number", ["POL2024001", "POL2024002"])[0] is False
    assert detect_pii("region", ["Central", "West"])[0] is False
    assert detect_pii("gross_premium", ["81292.19", "26117.73"])[0] is False


def test_dlp_firewall_blocks_leaks_without_echoing_secrets() -> None:
    secret_name = "Aarav Deshmukh"
    df = pl.DataFrame({"client_name": [secret_name, "Meera Iyer"]})
    fps = collect_pii_value_fingerprints(df, {"client_name"})
    assert secret_name in fps

    leaky_samples = [
        ("email", "contact: alice@acme.com"),
        ("ssn", "ssn=123-45-6789"),
        ("india_pan", "pan=ABCDE1234F"),
        ("india_aadhaar", "uid=2345 6789 0123"),
        ("credit_card", "cc=4532-0151-1283-0366"),
        ("phone", "tel=+91 98765 43210"),
        ("ipv4", "ip=192.168.10.25"),
        ("api_key", "key=AIzaSyDummySecretToken1234567890"),
        ("local_path_windows", r'path="E:\Python\AcmeAnalytics\data\model"'),
        ("local_path_posix", 'path="/Users/alice/clients/secret.csv"'),
        ("pii_value_fingerprint", f"customer={secret_name}"),
    ]
    for expected_rule, text in leaky_samples:
        findings = scan_prompt_for_leaks(text, forbidden_values=fps, check_paths=True)
        rules = {f.rule for f in findings}
        assert expected_rule in rules, f"Expected rule {expected_rule} for {text!r}, got {rules}"

    with pytest.raises(GovernanceViolationError) as exc_info:
        enforce_outbound_dlp(
            "system",
            f"leaky {secret_name} alice@acme.com",
            agent_name="analysis",
            forbidden_values=fps,
        )
    msg = str(exc_info.value)
    assert "No data was transmitted" in msg
    assert secret_name not in msg
    assert "alice@acme.com" not in msg

    # Clean metadata prompt passes with zero findings
    assert scan_prompt_for_leaks('{"column": "gross_premium", "type": "decimal"}') == []


def test_gemini_client_blocks_dlp_before_http_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSyTestKeyForUnitTestOnly123456789")
    client = GeminiClient()
    with patch("csv_to_pbip.agents.llm_client.httpx.post") as mock_post:
        with pytest.raises(GovernanceViolationError):
            client.complete(
                "system",
                "user email alice@private-client.com",
                ProfileSpec,
                agent_name="analysis",
            )
        mock_post.assert_not_called()


def test_airgap_blocks_non_mock_client(tmp_path: Path) -> None:
    csv_path = tmp_path / "orders.csv"
    csv_path.write_text(
        "order_id,order_date,revenue\n1,2026-01-01,100\n2,2026-01-02,200\n",
        encoding="utf-8",
    )
    with pytest.raises(GovernanceViolationError, match="forbids network LLM clients"):
        run_pipeline(
            csv_path,
            tmp_path / "out",
            governance="airgap",
            llm_client=_SpyLLMClient(),
        )

    res = runner.invoke(
        app,
        [
            "generate",
            str(csv_path),
            "--out",
            str(tmp_path / "airgap_out"),
            "--governance",
            "airgap",
        ],
    )
    assert res.exit_code == 0, res.output
    audit = json.loads(
        (tmp_path / "airgap_out" / "governance_audit.json").read_text(encoding="utf-8")
    )
    assert audit["governance_mode"] == "airgap"
    assert audit["allow_network_llm"] is False
    assert audit["network_calls_made"] == 0


def test_strict_mode_leaks_zero_rows_values_stats_or_paths(tmp_path: Path) -> None:
    csv_path = tmp_path / "client_book.csv"
    secret_note = "ProjectApolloConfidential99"
    csv_path.write_text(
        "policy_id,order_date,client_name,client_email,pan_card,region,salary,notes\n"
        f"POL9001,2026-01-01,Aarav Deshmukh,aarav@acme.com,ABCDE1234F,West,987654.32,{secret_note}\n"
        "POL9002,2026-01-02,Priya Nair,priya@acme.com,PQRSX5678Z,East,456789.10,InternalOnlyNote42\n",
        encoding="utf-8",
    )
    spy = _SpyLLMClient()
    manifest = run_pipeline(
        csv_path,
        tmp_path / "out_strict",
        governance="strict",
        include_sample_rows=True,  # must be overridden to False by strict policy!
        llm_client=spy,
    )
    assert manifest.governance_mode == "strict"
    assert manifest.include_sample_rows is False
    assert manifest.validation.passed is True

    forbidden_substrings = [
        "Aarav Deshmukh",
        "Priya Nair",
        "aarav@acme.com",
        "priya@acme.com",
        "ABCDE1234F",
        "PQRSX5678Z",
        "987654.32",
        "456789.10",
        "POL9001",
        secret_note,
        "InternalOnlyNote42",
        str(tmp_path),
    ]
    # Check user prompts (system prompts contain static format documentation examples)
    all_outbound = "\n".join(u for _, _, u in spy.calls)
    for token in forbidden_substrings:
        assert token not in all_outbound, f"Sensitive value leaked to LLM prompt: {token!r}"

    audit_raw = (tmp_path / "out_strict" / "governance_audit.json").read_text(encoding="utf-8")
    audit: dict[str, Any] = json.loads(audit_raw)
    assert audit["sample_rows_sent"] == 0
    assert audit["top_values_sent"] == 0
    assert audit["value_stats_sent"] is False
    assert audit["source_paths_redacted"] is True
    assert audit["dlp_checks_passed"] is True
    assert audit["network_calls_blocked"] == 0
    assert "client_name" in audit["pii_columns_detected"]
    assert "client_email" in audit["pii_columns_detected"]
    assert "pan_card" in audit["pii_columns_detected"]
    for token in ("Aarav Deshmukh", "aarav@acme.com", "ABCDE1234F", secret_note):
        assert token not in audit_raw


def test_zero_knowledge_mode_pseudonymizes_multi_table_schema(tmp_path: Path) -> None:
    model_dir = tmp_path / "secret_client_dir"
    model_dir.mkdir()
    (model_dir / "Dim_Date.csv").write_text(
        "DATE_ID,DATE,Year,Month,MonthName,Quarter\n"
        "20260301,2026-03-01,2026,3,March,1\n"
        "20260401,2026-04-01,2026,4,April,2\n",
        encoding="utf-8",
    )
    (model_dir / "Dim_Geography.csv").write_text(
        "GEO_ID,REGION\n1,North\n2,South\n", encoding="utf-8"
    )
    (model_dir / "Fact_Renewal.csv").write_text(
        "POLICY_NUMBER,GEO_ID,RENEWAL_DATE_ID,GROSS_PREMIUM,CLIENT_EMAIL\n"
        "POL777,1,20260301,12345.67,secret@client.org\n"
        "POL888,2,20260401,98765.43,vip@client.org\n",
        encoding="utf-8",
    )
    spy = _SpyLLMClient()
    out_dir = tmp_path / "zk_out"
    manifest = run_pipeline(
        model_dir,
        out_dir,
        governance="zero_knowledge",
        project_name="ZkDemo",
        llm_client=spy,
    )
    assert manifest.validation.passed is True
    assert manifest.governance_mode == "zero_knowledge"

    # Check user prompts (system prompts contain static format documentation examples)
    all_outbound = "\n".join(u for _, _, u in spy.calls)
    for hidden_name in (
        "secret_client_dir",
        "Fact Renewal",
        "Dim Geography",
        "gross_premium",
        "Gross Premium",
        "policy_number",
        "client_email",
        "secret@client.org",
        "12345.67",
        "POL777",
        "North",
        str(tmp_path),
    ):
        assert hidden_name not in all_outbound, (
            f"Real schema/data leaked in zero_knowledge: {hidden_name!r}"
        )

    # Verify de-tokenization restored real Power BI table/column names locally
    measures_tmdl = (
        out_dir / "ZkDemo.SemanticModel" / "definition" / "tables" / "_Measures.tmdl"
    ).read_text(encoding="utf-8")
    assert "'Fact Renewal'" in measures_tmdl
    assert "tbl_1" not in measures_tmdl
    assert "col_0" not in measures_tmdl

    audit = json.loads((out_dir / "governance_audit.json").read_text(encoding="utf-8"))
    assert audit["pseudonymized_schema"] is True
    assert audit["pseudonymized_tables_count"] >= 2
    assert audit["pseudonymized_columns_count"] >= 5


def test_zero_knowledge_mode_single_file(tmp_path: Path) -> None:
    csv_path = tmp_path / "secret_sales.csv"
    csv_path.write_text(
        "order_id,order_date,region,revenue\n1,2026-01-01,East,500.0\n2,2026-01-02,West,700.0\n",
        encoding="utf-8",
    )
    spy = _SpyLLMClient()
    out_dir = tmp_path / "zk_single"
    manifest = run_pipeline(
        csv_path,
        out_dir,
        governance="zero_knowledge",
        project_name="SingleZk",
        llm_client=spy,
    )
    assert manifest.validation.passed is True
    # Check user prompts (system prompts contain static format documentation examples)
    all_outbound = "\n".join(u for _, _, u in spy.calls)
    for hidden_name in ("secret_sales", "order_id", "revenue", "500.0", "East"):
        assert hidden_name not in all_outbound, (
            f"Leaked in single-file zero_knowledge: {hidden_name!r}"
        )
