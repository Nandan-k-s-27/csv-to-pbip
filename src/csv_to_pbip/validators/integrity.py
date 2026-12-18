"""Cross-artifact reference integrity validator for a compiled PBIP directory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from csv_to_pbip.validators.tmdl_check import TmdlParseResult, parse_and_validate_tmdl


class IntegrityResult(BaseModel):
    """Result of cross-checking PBIR visuals, relationships, and PBIP links."""

    passed: bool
    visual_fields_checked: int = 0
    errors: list[str] = Field(default_factory=list)


def validate_pbip_integrity(
    pbip_dir: Path,
    tmdl_result: TmdlParseResult | None = None,
) -> IntegrityResult:
    """Verify every PBIR visual field resolves to a real TMDL table/column/measure."""
    errors: list[str] = []
    sm_dirs = sorted(pbip_dir.glob("*.SemanticModel"))
    rep_dirs = sorted(pbip_dir.glob("*.Report"))

    if not sm_dirs:
        return IntegrityResult(passed=False, errors=["No *.SemanticModel folder found."])
    if not rep_dirs:
        return IntegrityResult(passed=False, errors=["No *.Report folder found."])

    sm_dir = sm_dirs[0]
    rep_dir = rep_dirs[0]

    # Check definition.pbir -> SemanticModel link
    pbir_path = rep_dir / "definition.pbir"
    if pbir_path.is_file():
        pbir_data: dict[str, Any] = json.loads(pbir_path.read_text(encoding="utf-8"))
        by_path = pbir_data.get("datasetReference", {}).get("byPath", {}).get("path")
        if isinstance(by_path, str):
            target = (rep_dir / by_path).resolve()
            if not target.is_dir():
                errors.append(f"definition.pbir points to missing SemanticModel: {by_path}")

    tmdl_res = tmdl_result if tmdl_result is not None else parse_and_validate_tmdl(sm_dir)
    if tmdl_result is None and not tmdl_res.passed:
        errors.extend(tmdl_res.errors)

    # Check duplicate page IDs and visual IDs; verify every visual field binding
    pages_dir = rep_dir / "definition" / "pages"
    pages_meta_path = pages_dir / "pages.json"
    if pages_meta_path.is_file():
        pages_meta: dict[str, Any] = json.loads(pages_meta_path.read_text(encoding="utf-8"))
        page_order = pages_meta.get("pageOrder", [])
        if len(page_order) != len(set(page_order)):
            errors.append("Duplicate page IDs in pages.json pageOrder")

    fields_checked = 0
    if pages_dir.is_dir():
        for page_dir in sorted(p for p in pages_dir.iterdir() if p.is_dir()):
            visuals_dir = page_dir / "visuals"
            if not visuals_dir.is_dir():
                continue
            seen_visual_names: set[str] = set()
            for v_json in sorted(visuals_dir.glob("*/visual.json")):
                v_data: dict[str, Any] = json.loads(v_json.read_text(encoding="utf-8"))
                v_name = v_data.get("name", "")
                if v_name in seen_visual_names:
                    errors.append(f"Page '{page_dir.name}': duplicate visual name '{v_name}'")
                seen_visual_names.add(v_name)

                query_state = v_data.get("visual", {}).get("query", {}).get("queryState", {})
                for bucket in query_state.values():
                    for proj in bucket.get("projections", []):
                        field = proj.get("field", {})
                        if "Measure" in field:
                            m = field["Measure"]
                            entity = m.get("Expression", {}).get("SourceRef", {}).get("Entity", "")
                            prop = m.get("Property", "")
                            fields_checked += 1
                            if prop not in tmdl_res.measures_by_table.get(entity, []):
                                errors.append(
                                    f"Visual '{v_name}' references missing measure '{entity}[{prop}]'"
                                )
                        elif "Column" in field:
                            c = field["Column"]
                            entity = c.get("Expression", {}).get("SourceRef", {}).get("Entity", "")
                            prop = c.get("Property", "")
                            fields_checked += 1
                            if prop not in tmdl_res.columns_by_table.get(entity, []):
                                errors.append(
                                    f"Visual '{v_name}' references missing column '{entity}[{prop}]'"
                                )

    return IntegrityResult(
        passed=len(errors) == 0,
        visual_fields_checked=fields_checked,
        errors=errors,
    )
