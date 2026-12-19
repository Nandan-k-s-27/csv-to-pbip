"""Validate the hand-written reference PBIP fixture against vendored Microsoft schemas."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from csv_to_pbip.validators.json_schema import build_schema_registry

ROOT_DIR = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT_DIR / "tests" / "fixtures" / "reference_pbip"


REFERENCE_JSON_FILES = [
    FIXTURE_DIR / "Reference.pbip",
    FIXTURE_DIR / "Reference.SemanticModel" / "definition.pbism",
    FIXTURE_DIR / "Reference.Report" / "definition.pbir",
    FIXTURE_DIR / "Reference.Report" / "definition" / "version.json",
    FIXTURE_DIR / "Reference.Report" / "definition" / "report.json",
    FIXTURE_DIR / "Reference.Report" / "definition" / "pages" / "pages.json",
    FIXTURE_DIR / "Reference.Report" / "definition" / "pages" / "Overview" / "page.json",
    FIXTURE_DIR
    / "Reference.Report"
    / "definition"
    / "pages"
    / "Overview"
    / "visuals"
    / "card1"
    / "visual.json",
]


@pytest.mark.parametrize("json_path", REFERENCE_JSON_FILES, ids=lambda p: p.name)
def test_reference_pbip_json_validates_against_schema(json_path: Path) -> None:
    """Every PBIP/PBIR JSON file in the reference fixture must validate offline."""
    registry, schemas_by_id = build_schema_registry()
    payload: dict[str, Any] = json.loads(json_path.read_text(encoding="utf-8"))
    schema_uri = payload.get("$schema")
    assert isinstance(schema_uri, str), f"Missing $schema in {json_path}"
    assert schema_uri in schemas_by_id, f"Unvendored $schema in {json_path}: {schema_uri}"

    schema = schemas_by_id[schema_uri]
    validator = jsonschema.Draft7Validator(schema, registry=registry)
    errors = sorted(validator.iter_errors(payload), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors)


def test_reference_pbip_tmdl_files_exist() -> None:
    """Verify the reference semantic model contains the required TMDL files."""
    defn_dir = FIXTURE_DIR / "Reference.SemanticModel" / "definition"
    assert (defn_dir / "database.tmdl").is_file()
    assert (defn_dir / "model.tmdl").is_file()
    assert (defn_dir / "tables" / "Sales.tmdl").is_file()
