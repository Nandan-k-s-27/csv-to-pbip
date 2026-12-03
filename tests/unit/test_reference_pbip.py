"""Validate the hand-written reference PBIP fixture against vendored Microsoft schemas."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from referencing import Registry, Resource

ROOT_DIR = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = ROOT_DIR / "schemas"
FIXTURE_DIR = ROOT_DIR / "tests" / "fixtures" / "reference_pbip"


def _build_offline_registry() -> tuple[Registry[Any], dict[str, dict[str, Any]]]:
    """Load all vendored schemas into an offline referencing Registry."""
    resources: list[tuple[str, Resource[Any]]] = []
    schemas_by_id: dict[str, dict[str, Any]] = {}

    for schema_path in SCHEMAS_DIR.rglob("*.json"):
        data: dict[str, Any] = json.loads(schema_path.read_text(encoding="utf-8"))
        schema_id = data.get("$id")
        if isinstance(schema_id, str):
            resource = Resource.from_contents(data)
            resources.append((schema_id, resource))
            schemas_by_id[schema_id] = data
            # Also register normalized URI in case of embedded schema $id typo
            if schema_path.name == "schema-embedded.json":
                rel = schema_path.relative_to(SCHEMAS_DIR).as_posix()
                canonical = f"https://developer.microsoft.com/json-schemas/fabric/item/{rel}"
                resources.append((canonical, resource))
                schemas_by_id[canonical] = data

    registry: Registry[Any] = Registry().with_resources(resources)
    return registry, schemas_by_id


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
    registry, schemas_by_id = _build_offline_registry()
    payload: dict[str, Any] = json.loads(json_path.read_text(encoding="utf-8"))
    schema_uri = payload.get("$schema")
    assert isinstance(schema_uri, str) and schema_uri in schemas_by_id, (
        f"Missing or unvendored $schema in {json_path}: {schema_uri}"
    )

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
