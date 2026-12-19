"""Offline JSON-Schema validator for PBIP/PBIR files using vendored Microsoft schemas."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
from pydantic import BaseModel, Field
from referencing import Registry, Resource


def _default_schemas_dir() -> Path:
    repo_dir = Path(__file__).resolve().parents[3] / "schemas"
    if repo_dir.is_dir():
        return repo_dir
    return Path(__file__).resolve().parents[1] / "_schemas"


DEFAULT_SCHEMAS_DIR = _default_schemas_dir()


class SchemaValidationResult(BaseModel):
    """Result of validating all PBIP/PBIR JSON files against vendored schemas."""

    passed: bool
    files_checked: int
    errors: list[str] = Field(default_factory=list)


@lru_cache(maxsize=4)
def build_schema_registry(
    schemas_dir: Path = DEFAULT_SCHEMAS_DIR,
) -> tuple[Registry[Any], dict[str, dict[str, Any]]]:
    """Load all vendored JSON schemas into an offline referencing Registry."""
    resources: list[tuple[str, Resource[Any]]] = []
    schemas_by_id: dict[str, dict[str, Any]] = {}

    for schema_path in schemas_dir.rglob("*.json"):
        data: dict[str, Any] = json.loads(schema_path.read_text(encoding="utf-8"))
        schema_id = data.get("$id")
        if isinstance(schema_id, str):
            resource = Resource.from_contents(data)
            resources.append((schema_id, resource))
            schemas_by_id[schema_id] = data
            if schema_path.name == "schema-embedded.json":
                rel = schema_path.relative_to(schemas_dir).as_posix()
                canonical = f"https://developer.microsoft.com/json-schemas/fabric/item/{rel}"
                resources.append((canonical, resource))
                schemas_by_id[canonical] = data

    return Registry().with_resources(resources), schemas_by_id


def validate_pbip_json_schemas(
    pbip_dir: Path,
    schemas_dir: Path = DEFAULT_SCHEMAS_DIR,
) -> SchemaValidationResult:
    """Validate all .pbip, .pbism, .pbir, and definition/*.json files in a PBIP directory."""
    registry, schemas_by_id = build_schema_registry(schemas_dir)
    errors: list[str] = []
    files_checked = 0

    candidates: list[Path] = []
    candidates.extend(pbip_dir.glob("*.pbip"))
    candidates.extend(pbip_dir.glob("*.SemanticModel/definition.pbism"))
    candidates.extend(pbip_dir.glob("*.Report/definition.pbir"))
    for report_dir in pbip_dir.glob("*.Report/definition"):
        candidates.extend(report_dir.rglob("*.json"))

    for path in sorted(set(candidates)):
        files_checked += 1
        try:
            payload: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{path}: invalid JSON: {exc}")
            continue

        schema_uri = payload.get("$schema")
        if not isinstance(schema_uri, str) or schema_uri not in schemas_by_id:
            errors.append(f"{path}: missing or unvendored $schema '{schema_uri}'")
            continue

        validator = jsonschema.Draft7Validator(schemas_by_id[schema_uri], registry=registry)
        for err in sorted(validator.iter_errors(payload), key=lambda e: list(e.path)):
            loc = ".".join(str(p) for p in err.path) or "<root>"
            errors.append(f"{path.name} ({loc}): {err.message}")

    return SchemaValidationResult(
        passed=len(errors) == 0,
        files_checked=files_checked,
        errors=errors,
    )
