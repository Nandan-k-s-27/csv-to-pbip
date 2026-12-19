"""Deterministic compiler for the top-level .pbip project entry file."""

from __future__ import annotations

import json
from pathlib import Path

SCHEMA_PBIP = (
    "https://developer.microsoft.com/json-schemas/fabric/pbip/pbipProperties/1.0.0/schema.json"
)


def write_pbip_file(project_dir: Path, project_name: str, report_folder_name: str) -> Path:
    """Write <project_name>.pbip linking to the report folder."""
    project_dir.mkdir(parents=True, exist_ok=True)
    pbip_path = project_dir / f"{project_name}.pbip"
    payload = {
        "$schema": SCHEMA_PBIP,
        "version": "1.0",
        "artifacts": [{"report": {"path": report_folder_name}}],
        "settings": {"enableAutoRecovery": True},
    }
    pbip_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return pbip_path
