"""End-to-end integration tests for the pipeline and Typer CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from csv_to_pbip.cli import app

runner = CliRunner()


def test_cli_generate_validate_and_profile(tmp_path: Path) -> None:
    csv_path = tmp_path / "orders.csv"
    csv_path.write_text(
        "order_id,order_date,region,customer_email,revenue\n"
        "1,2026-01-01,East,a@example.com,100.50\n"
        "2,2026-01-02,West,b@example.com,200.00\n"
        "3,2026-01-03,East,c@example.com,150.25\n",
        encoding="utf-8",
    )

    # Profile with --no-sample-rows
    prof_path = tmp_path / "profile.json"
    res_prof = runner.invoke(
        app, ["profile", str(csv_path), "--out", str(prof_path), "--no-sample-rows"]
    )
    assert res_prof.exit_code == 0, res_prof.output
    prof_data = json.loads(prof_path.read_text(encoding="utf-8"))
    assert prof_data["sample_rows"] == []
    assert "customer_email" in prof_data["pii_masked_columns"]

    # Generate PBIP in mock mode
    out_dir = tmp_path / "out_pbip"
    res_gen = runner.invoke(
        app,
        ["generate", str(csv_path), "--out", str(out_dir), "--mock", "--no-sample-rows"],
    )
    assert res_gen.exit_code == 0, res_gen.output
    assert (out_dir / "Orders.pbip").is_file()
    assert (out_dir / "run_manifest.json").is_file()

    # Validate generated PBIP via CLI
    res_val = runner.invoke(app, ["validate", str(out_dir)])
    assert res_val.exit_code == 0, res_val.output
    val_data = json.loads(res_val.output)
    assert val_data["passed"] is True
    assert val_data["schema_valid"] is True
    assert val_data["tmdl_valid"] is True
    assert val_data["integrity_valid"] is True


def test_pipeline_accumulates_telemetry_across_retries(tmp_path: Path) -> None:
    from pydantic import BaseModel

    from csv_to_pbip.agents.analysis_agent import build_deterministic_analysis_json
    from csv_to_pbip.agents.dax_agent import build_deterministic_measures_json
    from csv_to_pbip.agents.llm_client import LLMResponse, compute_prompt_hash
    from csv_to_pbip.agents.model_agent import build_deterministic_model_json
    from csv_to_pbip.agents.report_agent import build_deterministic_report_json
    from csv_to_pbip.pipeline import run_pipeline
    from csv_to_pbip.specs.analysis import AnalysisSpec
    from csv_to_pbip.specs.measures import MeasureSetSpec
    from csv_to_pbip.specs.model import ModelSpec
    from csv_to_pbip.specs.profile import ProfileSpec

    csv_path = tmp_path / "sales.csv"
    csv_path.write_text(
        "order_id,order_date,region,revenue\n1,2026-01-01,East,100.0\n2,2026-01-02,West,200.0\n",
        encoding="utf-8",
    )

    class _RetryingClient:
        def __init__(self) -> None:
            self.dax_calls = 0

        def complete(
            self,
            system_prompt: str,
            user_prompt: str,
            schema: type[BaseModel],
            agent_name: str = "agent",
        ) -> LLMResponse:
            h = compute_prompt_hash(system_prompt, user_prompt)
            if agent_name == "analysis":
                raw = user_prompt.split("PROFILE_JSON:\n", 1)[1].strip()
                content = build_deterministic_analysis_json(ProfileSpec.model_validate_json(raw))
            elif agent_name == "model":
                a_raw = user_prompt.split("ANALYSIS_JSON:\n", 1)[1].split("\n\nPROFILE_JSON:\n", 1)[
                    0
                ]
                p_raw = user_prompt.split("\n\nPROFILE_JSON:\n", 1)[1]
                content = build_deterministic_model_json(
                    AnalysisSpec.model_validate_json(a_raw.strip()),
                    ProfileSpec.model_validate_json(p_raw.strip()),
                )
            elif agent_name == "dax":
                self.dax_calls += 1
                a_raw = user_prompt.split("ANALYSIS_JSON:\n", 1)[1].split("\n\nMODEL_JSON:\n", 1)[0]
                m_raw = user_prompt.split("\n\nMODEL_JSON:\n", 1)[1]
                analysis = AnalysisSpec.model_validate_json(a_raw.strip())
                model = ModelSpec.model_validate_json(m_raw.strip())
                if self.dax_calls == 1:
                    # Force a lint failure so pipeline retries DAX stage once
                    content = json.dumps(
                        {
                            "measures": [
                                {
                                    "name": "Bad Measure",
                                    "pattern": "sum",
                                    "table": "_Measures",
                                    "base_table": "MissingTable",
                                    "column": "revenue",
                                }
                            ]
                        }
                    )
                else:
                    content = build_deterministic_measures_json(analysis, model)
            else:
                a_raw = user_prompt.split("ANALYSIS_JSON:\n", 1)[1].split("\n\nMODEL_JSON:\n", 1)[0]
                m_raw = user_prompt.split("\n\nMODEL_JSON:\n", 1)[1].split(
                    "\n\nMEASURES_JSON:\n", 1
                )[0]
                ms_raw = user_prompt.split("\n\nMEASURES_JSON:\n", 1)[1]
                content = build_deterministic_report_json(
                    AnalysisSpec.model_validate_json(a_raw.strip()),
                    ModelSpec.model_validate_json(m_raw.strip()),
                    MeasureSetSpec.model_validate_json(ms_raw.strip()),
                )
            return LLMResponse(
                content=content,
                input_tokens=10,
                output_tokens=20,
                cost_usd=0.01,
                model="test-retry",
                prompt_hash=h,
            )

    manifest = run_pipeline(csv_path, tmp_path / "out", llm_client=_RetryingClient())
    assert manifest.stages["dax"].attempts == 2
    assert manifest.stages["dax"].input_tokens == 20
    assert manifest.stages["dax"].output_tokens == 40
    assert manifest.stages["dax"].cost_usd == 0.02
    assert len(manifest.stages["dax"].prompt_hashes) == 2
