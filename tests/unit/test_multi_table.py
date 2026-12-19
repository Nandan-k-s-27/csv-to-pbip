"""Unit and integration tests for multi-table star-schema directory ingestion."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from csv_to_pbip.agents.model_agent import normalize_model_spec
from csv_to_pbip.cli import app
from csv_to_pbip.compilers.m_query import build_table_m_partition
from csv_to_pbip.ingest.multi_table import discover_table_files, load_multi_table_directory
from csv_to_pbip.specs.model import ColumnSpec, TableSpec

runner = CliRunner()


def _write_star_schema_fixture(model_dir: Path) -> None:
    model_dir.mkdir(parents=True, exist_ok=True)
    (model_dir / "Dim_Date.csv").write_text(
        "DATE_ID,DATE,Year,Month,MonthName,Quarter\n"
        "20260301,2026-03-01,2026,3,March,1\n"
        "20260302,2026-03-02,2026,3,March,1\n"
        "20260401,2026-04-01,2026,4,April,2\n",
        encoding="utf-8",
    )
    (model_dir / "Dim_Geography.csv").write_text(
        "GEO_ID,REGION,BRANCH\n"
        "1,Central,Bhopal\n"
        "2,West,Pune\n",
        encoding="utf-8",
    )
    (model_dir / "Dim_RM.csv").write_text(
        "RM_ID,RELATIONSHIP_MANAGER\n"
        "10,RM_001\n"
        "20,RM_002\n",
        encoding="utf-8",
    )
    (model_dir / "Fact_Renewal.csv").write_text(
        "POLICY_NUMBER,RM_ID,GEO_ID,RENEWAL_DATE_ID,PREMIUM,PR_RATIO,CLIENT_CONTACTED,IS_RENEWED\n"
        "POL001,10,1,20260301,1000.50,1.05,Yes,true\n"
        "POL002,20,2,20260401,2000.75,0.95,No,false\n"
        "POL003,10,2,,1500.25,1.00,Yes,true\n",
        encoding="utf-8",
    )


def test_discover_table_files_errors(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(ValueError, match="No supported dataset files"):
        discover_table_files(empty_dir)

    file_path = tmp_path / "not_a_dir.csv"
    file_path.write_text("a\n1\n", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        discover_table_files(file_path)


def test_m_query_supports_folder_source_file() -> None:
    date_table = TableSpec(
        name="Dim Date",
        table_kind="date",
        source_file="Dim_Date.csv",
        source_columns=["date", "year"],
        is_date_table=True,
        date_column="Date",
        columns=[
            ColumnSpec(name="Date", source_column="date", data_type="dateTime", is_key=True),
            ColumnSpec(name="Year", source_column="year", data_type="int64"),
        ],
    )
    m_csv = build_table_m_partition(date_table)
    assert "Dim_Date.csv" in m_csv
    assert "Csv.Document(File.Contents(" in m_csv
    assert "List.Dates(" not in m_csv

    parquet_table = TableSpec(
        name="Fact Sales",
        table_kind="fact",
        source_file="fact_sales.parquet",
        source_columns=["amount"],
        columns=[ColumnSpec(name="Amount", source_column="amount", data_type="double")],
    )
    m_pq = build_table_m_partition(parquet_table, source_format="csv")
    assert "Parquet.Document(File.Contents(" in m_pq
    assert "fact_sales.parquet" in m_pq


def test_load_multi_table_directory_discovers_star_schema(tmp_path: Path) -> None:
    model_dir = tmp_path / "model"
    _write_star_schema_fixture(model_dir)

    bundle = load_multi_table_directory(
        model_dir,
        source_path_default=str(tmp_path / "out" / "data"),
        model_name="StarDemo",
    )

    assert bundle.primary_fact.table_name == "Fact Renewal"
    assert "renewal_date" in bundle.primary_fact.cleaned_df.columns
    assert bundle.primary_fact.cleaned_df.get_column("renewal_date").null_count() == 1
    import polars as pl

    assert bundle.primary_fact.cleaned_df.schema["client_contacted"] == pl.Boolean
    assert bundle.primary_fact.cleaned_df.get_column("client_contacted").to_list() == [
        True,
        False,
        True,
    ]

    tables_by_name = {t.name: t for t in bundle.model_spec.tables}
    assert {"Fact Renewal", "Dim Geography", "Dim RM", "Dim Date", "_Measures"} == set(
        tables_by_name
    )
    assert tables_by_name["Dim Date"].source_file == "Dim_Date.csv"
    assert tables_by_name["Dim RM"].name == "Dim RM"

    fact_cols = {c.name: c for c in tables_by_name["Fact Renewal"].columns}
    assert fact_cols["Policy Number"].is_key is True
    assert fact_cols["Premium"].is_key is False
    assert fact_cols["Premium"].summarize_by == "sum"
    assert fact_cols["PR Ratio"].summarize_by == "none"
    assert fact_cols["Renewal Date"].is_hidden is True
    assert fact_cols["Geo ID"].is_hidden is True

    normalized = normalize_model_spec(bundle.model_spec)
    norm_tables = {t.name: t for t in normalized.tables}
    assert norm_tables["Dim Date"].source_file == "Dim_Date.csv"

    rel_targets = {(r.from_table, r.from_column, r.to_table, r.to_column) for r in normalized.relationships}
    assert ("Fact Renewal", "Renewal Date", "Dim Date", "Date") in rel_targets
    assert ("Fact Renewal", "Geo ID", "Dim Geography", "Geo ID") in rel_targets
    assert ("Fact Renewal", "RM ID", "Dim RM", "RM ID") in rel_targets


def test_cli_generate_and_validate_multi_table_directory(tmp_path: Path) -> None:
    model_dir = tmp_path / "model"
    out_dir = tmp_path / "star_pbip"
    _write_star_schema_fixture(model_dir)

    res_gen = runner.invoke(
        app,
        [
            "generate",
            str(model_dir),
            "--out",
            str(out_dir),
            "--mock",
            "--no-sample-rows",
            "--project-name",
            "StarDemo",
        ],
    )
    assert res_gen.exit_code == 0, res_gen.output
    assert (out_dir / "StarDemo.pbip").is_file()
    for fname in ("Dim_Date.csv", "Dim_Geography.csv", "Dim_RM.csv", "Fact_Renewal.csv"):
        assert (out_dir / "data" / fname).is_file()

    dim_date_tmdl = (
        out_dir / "StarDemo.SemanticModel" / "definition" / "tables" / "Dim Date.tmdl"
    ).read_text(encoding="utf-8")
    assert "dataCategory: Time" in dim_date_tmdl
    assert "Dim_Date.csv" in dim_date_tmdl
    assert "List.Dates(" not in dim_date_tmdl

    rels_tmdl = (
        out_dir / "StarDemo.SemanticModel" / "definition" / "relationships.tmdl"
    ).read_text(encoding="utf-8")
    assert "Dim Date" in rels_tmdl
    assert "Dim Geography" in rels_tmdl
    assert "Dim RM" in rels_tmdl

    overview_bar = json.loads(
        (
            out_dir
            / "StarDemo.Report"
            / "definition"
            / "pages"
            / "Overview"
            / "visuals"
            / "ov_bar"
            / "visual.json"
        ).read_text(encoding="utf-8")
    )
    cat_prop = overview_bar["visual"]["query"]["queryState"]["Category"]["projections"][0]["field"][
        "Column"
    ]["Property"]
    assert cat_prop == "Region"

    res_val = runner.invoke(app, ["validate", str(out_dir)])
    assert res_val.exit_code == 0, res_val.output
    val_data = json.loads(res_val.output)
    assert val_data["passed"] is True
    assert val_data["schema_valid"] is True
    assert val_data["tmdl_valid"] is True
    assert val_data["integrity_valid"] is True


def test_dynamic_discovery_unprefixed_multiple_facts_and_generic_ids(tmp_path: Path) -> None:
    # Unprefixed tables where a dimension has more rows than the fact table,
    # plus two dims that both use a generic 'id' PK column.
    unprefixed = tmp_path / "unprefixed"
    unprefixed.mkdir()
    (unprefixed / "customers.csv").write_text(
        "id,name_label\n1,C1\n2,C2\n3,C3\n4,C4\n5,C5\n",
        encoding="utf-8",
    )
    (unprefixed / "products.csv").write_text(
        "id,category\n1,Books\n2,Tech\n3,Home\n4,Toys\n5,Food\n",
        encoding="utf-8",
    )
    (unprefixed / "orders.csv").write_text(
        "order_id,customer_id,product_id,amount\n"
        "100,1,2,50.0\n"
        "101,2,1,75.0\n"
        "102,3,2,90.0\n",
        encoding="utf-8",
    )
    bundle = load_multi_table_directory(
        unprefixed,
        source_path_default=str(tmp_path / "out" / "data"),
        model_name="UnprefixedDemo",
    )
    assert bundle.primary_fact.table_name == "Orders"
    rels = {(r.from_table, r.from_column, r.to_table, r.to_column) for r in bundle.model_spec.relationships}
    assert ("Orders", "Customer ID", "Customers", "ID") in rels
    assert ("Orders", "Product ID", "Products", "ID") in rels
    # Generic 'id' PK must NOT cross-join customer_id -> Products.id or product_id -> Customers.id
    assert ("Orders", "Customer ID", "Products", "ID") not in rels
    assert ("Orders", "Product ID", "Customers", "ID") not in rels

    # Multiple fact tables sharing dimensions
    multi_fact = tmp_path / "multi_fact"
    multi_fact.mkdir()
    (multi_fact / "Dim_Product.csv").write_text("product_id,product\n1,A\n2,B\n", encoding="utf-8")
    (multi_fact / "Dim_Store.csv").write_text("store_id,store\n10,S1\n20,S2\n", encoding="utf-8")
    (multi_fact / "Fact_Sales.csv").write_text(
        "sale_id,product_id,store_id,revenue\n1,1,10,100.0\n2,2,20,200.0\n",
        encoding="utf-8",
    )
    (multi_fact / "Fact_Returns.csv").write_text(
        "return_id,product_id,store_id,refund\n1,1,10,20.0\n",
        encoding="utf-8",
    )
    mf_bundle = load_multi_table_directory(
        multi_fact,
        source_path_default=str(tmp_path / "mf_out" / "data"),
        model_name="MultiFactDemo",
    )
    mf_rels = {(r.from_table, r.to_table) for r in mf_bundle.model_spec.relationships}
    assert ("Fact Sales", "Dim Product") in mf_rels
    assert ("Fact Sales", "Dim Store") in mf_rels
    assert ("Fact Returns", "Dim Product") in mf_rels
    assert ("Fact Returns", "Dim Store") in mf_rels


def test_resolve_default_input_and_replace_output(tmp_path: Path) -> None:
    from csv_to_pbip.pipeline import resolve_default_input_path, run_pipeline

    src_dir = tmp_path / "input" / "source"
    star_dir = tmp_path / "input" / "star_schema"
    out_dir = tmp_path / "output"
    src_dir.mkdir(parents=True)
    star_dir.mkdir(parents=True)

    with pytest.raises(FileNotFoundError):
        resolve_default_input_path(source_dir=src_dir, star_schema_dir=star_dir)

    src_file = src_dir / "first.csv"
    src_file.write_text(
        "order_id,order_date,region,revenue\n1,2026-01-01,East,10\n2,2026-01-02,West,20\n",
        encoding="utf-8",
    )
    assert resolve_default_input_path(source_dir=src_dir, star_schema_dir=star_dir) == src_file

    run_pipeline(src_file, out_dir, mock=True, project_name="FirstProj")
    assert (out_dir / "FirstProj.pbip").is_file()
    assert (out_dir / "data" / "first.csv").is_file()

    # Dropping star schema tables takes priority and replaces old output cleanly
    _write_star_schema_fixture(star_dir)
    assert resolve_default_input_path(source_dir=src_dir, star_schema_dir=star_dir) == star_dir

    run_pipeline(star_dir, out_dir, mock=True, project_name="SecondProj")
    assert not (out_dir / "FirstProj.pbip").exists()
    assert not (out_dir / "FirstProj.SemanticModel").exists()
    assert not (out_dir / "FirstProj.Report").exists()
    assert not (out_dir / "data" / "first.csv").exists()
    assert (out_dir / "SecondProj.pbip").is_file()
    assert (out_dir / "data" / "Fact_Renewal.csv").is_file()

