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
