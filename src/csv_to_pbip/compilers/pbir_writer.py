"""Deterministic compiler from ReportSpec to schema-compliant PBIR JSON files."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from csv_to_pbip.compilers.layout import PAGE_HEIGHT, PAGE_WIDTH, grid_to_pixels
from csv_to_pbip.compilers.quoting import is_safe_path_segment, single_line
from csv_to_pbip.compilers.theme import build_accessible_theme
from csv_to_pbip.specs.report import FieldBinding, ReportSpec, VisualSpec

_REPORT_VERSION_AT_IMPORT = {
    "visual": "1.8.95",
    "report": "2.0.95",
    "page": "1.3.95",
}


def _safe_child_dir(parent: Path, segment: str, label: str) -> Path:
    if not is_safe_path_segment(segment):
        raise ValueError(f"Unsafe PBIR {label} id: {segment!r}")
    parent_resolved = parent.resolve()
    child = (parent / segment).resolve()
    if child.parent != parent_resolved:
        raise ValueError(f"PBIR {label} id escapes target directory: {segment!r}")
    return child


SCHEMA_DEFINITION_PBIR = "https://developer.microsoft.com/json-schemas/fabric/item/report/definitionProperties/2.0.0/schema.json"
SCHEMA_VERSION = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/versionMetadata/1.0.0/schema.json"
SCHEMA_REPORT = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/report/3.3.0/schema.json"
SCHEMA_PAGES_META = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/pagesMetadata/1.1.0/schema.json"
SCHEMA_PAGE = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/2.1.0/schema.json"
SCHEMA_VISUAL = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/2.13.0/schema.json"


def _literal_expr(value: str) -> dict[str, Any]:
    return {"expr": {"Literal": {"Value": value}}}


def _color_expr(hex_color: str) -> dict[str, Any]:
    return {"solid": {"color": _literal_expr(f"'{hex_color}'")}}


def _build_projection(binding: FieldBinding) -> dict[str, Any]:
    kind = "Measure" if binding.is_measure else "Column"
    return {
        "field": {
            kind: {
                "Expression": {"SourceRef": {"Entity": binding.entity}},
                "Property": binding.property,
            }
        },
        "queryRef": f"{binding.entity}.{binding.property}",
        "nativeQueryRef": binding.property,
    }


_SINGLE_BUCKET_VISUALS = frozenset({"card", "slicer", "tableEx"})
_CATEGORY_ALIASES = frozenset({"category", "x", "x_axis", "xaxis", "axis", "location"})
_Y_ALIASES = frozenset({"y", "y_axis", "yaxis", "value", "values", "size"})
_VALUES_ALIASES = frozenset(
    {"value", "values", "row", "rows", "column", "columns", "field", "fields"}
)


def _normalize_role(visual_type: str, role: str) -> str:
    """Normalize FieldBinding role names to case-sensitive PBIR queryState bucket keys."""
    low = role.strip().lower()
    if visual_type in _SINGLE_BUCKET_VISUALS:
        if low in _VALUES_ALIASES:
            return "Values"
        return role
    if low in _CATEGORY_ALIASES:
        return "Category"
    if low in _Y_ALIASES:
        return "Y"
    if low == "series":
        return "Series"
    return role


def _build_visual_json(visual: VisualSpec, z_index: int, tab_order: int) -> dict[str, Any]:
    box = grid_to_pixels(visual.grid)
    query_state: dict[str, dict[str, Any]] = {}
    for b in visual.bindings:
        norm_role = _normalize_role(visual.visual_type, b.role)
        bucket = query_state.setdefault(norm_role, {"projections": []})
        bucket["projections"].append(_build_projection(b))

    escaped_title = single_line(visual.title).replace("'", "''")
    escaped_alt = single_line(visual.alt_text or visual.title).replace("'", "''")

    return {
        "$schema": SCHEMA_VISUAL,
        "name": visual.id,
        "position": {
            "x": box.x,
            "y": box.y,
            "width": box.width,
            "height": box.height,
            "z": z_index,
            "tabOrder": tab_order,
        },
        "visual": {
            "visualType": visual.visual_type,
            "query": {"queryState": query_state},
            "visualContainerObjects": {
                "title": [
                    {
                        "properties": {
                            "show": _literal_expr("true"),
                            "text": _literal_expr(f"'{escaped_title}'"),
                            "fontColor": _color_expr("#0F172A"),
                            "fontSize": _literal_expr("12D"),
                            "bold": _literal_expr("true"),
                        }
                    }
                ],
                "background": [
                    {
                        "properties": {
                            "show": _literal_expr("true"),
                            "color": _color_expr("#FFFFFF"),
                            "transparency": _literal_expr("0D"),
                        }
                    }
                ],
                "border": [
                    {
                        "properties": {
                            "show": _literal_expr("true"),
                            "color": _color_expr("#E2E8F0"),
                            "radius": _literal_expr("10D"),
                            "width": _literal_expr("1D"),
                        }
                    }
                ],
                "dropShadow": [
                    {
                        "properties": {
                            "show": _literal_expr("true"),
                            "preset": _literal_expr("'Custom'"),
                            "position": _literal_expr("'Outer'"),
                            "color": _color_expr("#0F172A"),
                            "transparency": _literal_expr("92D"),
                            "shadowBlur": _literal_expr("12D"),
                            "shadowDistance": _literal_expr("4D"),
                            "angle": _literal_expr("90D"),
                        }
                    }
                ],
                "padding": [
                    {
                        "properties": {
                            "top": _literal_expr("8D"),
                            "bottom": _literal_expr("8D"),
                            "left": _literal_expr("12D"),
                            "right": _literal_expr("12D"),
                        }
                    }
                ],
                "general": [
                    {
                        "properties": {
                            "altText": _literal_expr(f"'{escaped_alt}'"),
                        }
                    }
                ],
            },
        },
    }


def compile_pbir_report(
    report_spec: ReportSpec,
    report_dir: Path,
    semantic_model_folder_name: str,
) -> list[Path]:
    """Compile ReportSpec into a PBIR Report directory."""
    defn_dir = report_dir / "definition"
    pages_dir = defn_dir / "pages"
    if pages_dir.exists():
        shutil.rmtree(pages_dir)
    resources_dir = report_dir / "StaticResources" / "RegisteredResources"
    pages_dir.mkdir(parents=True, exist_ok=True)
    resources_dir.mkdir(parents=True, exist_ok=True)

    written: list[Path] = []

    # Custom accessible theme resource
    theme_path = resources_dir / "AccessibleTheme.json"
    theme_path.write_text(json.dumps(build_accessible_theme(), indent=2) + "\n", encoding="utf-8")
    written.append(theme_path)

    # definition.pbir
    pbir_path = report_dir / "definition.pbir"
    pbir_path.write_text(
        json.dumps(
            {
                "$schema": SCHEMA_DEFINITION_PBIR,
                "version": "4.0",
                "datasetReference": {"byPath": {"path": f"../{semantic_model_folder_name}"}},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    written.append(pbir_path)

    # definition/version.json
    ver_path = defn_dir / "version.json"
    ver_path.write_text(
        json.dumps({"$schema": SCHEMA_VERSION, "version": "2.0.0"}, indent=2) + "\n",
        encoding="utf-8",
    )
    written.append(ver_path)

    # definition/report.json
    report_path = defn_dir / "report.json"
    report_path.write_text(
        json.dumps(
            {
                "$schema": SCHEMA_REPORT,
                "themeCollection": {
                    "baseTheme": {
                        "name": "CY24SU10",
                        "reportVersionAtImport": dict(_REPORT_VERSION_AT_IMPORT),
                        "type": "SharedResources",
                    },
                    "customTheme": {
                        "name": "AccessibleTheme.json",
                        "reportVersionAtImport": dict(_REPORT_VERSION_AT_IMPORT),
                        "type": "RegisteredResources",
                    },
                },
                "resourcePackages": [
                    {
                        "name": "RegisteredResources",
                        "type": "RegisteredResources",
                        "items": [
                            {
                                "name": "AccessibleTheme.json",
                                "path": "AccessibleTheme.json",
                                "type": "CustomTheme",
                            }
                        ],
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    written.append(report_path)

    # definition/pages/pages.json
    page_ids = [p.id for p in report_spec.pages]
    pages_meta_path = pages_dir / "pages.json"
    pages_meta_payload: dict[str, Any] = {
        "$schema": SCHEMA_PAGES_META,
        "pageOrder": page_ids,
    }
    if page_ids:
        pages_meta_payload["activePageName"] = page_ids[0]
    pages_meta_path.write_text(json.dumps(pages_meta_payload, indent=2) + "\n", encoding="utf-8")
    written.append(pages_meta_path)

    # Pages and visuals
    seen_pages: set[str] = set()
    for page in report_spec.pages:
        if page.id in seen_pages:
            raise ValueError(f"Duplicate PBIR page id: {page.id!r}")
        seen_pages.add(page.id)
        p_dir = _safe_child_dir(pages_dir, page.id, "page")
        v_root = p_dir / "visuals"
        v_root.mkdir(parents=True, exist_ok=True)

        p_json = p_dir / "page.json"
        p_json.write_text(
            json.dumps(
                {
                    "$schema": SCHEMA_PAGE,
                    "name": page.id,
                    "displayName": page.display_name,
                    "displayOption": "FitToPage",
                    "width": PAGE_WIDTH,
                    "height": PAGE_HEIGHT,
                    "objects": {
                        "background": [
                            {
                                "properties": {
                                    "color": _color_expr("#F1F5F9"),
                                    "transparency": _literal_expr("0D"),
                                }
                            }
                        ]
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        written.append(p_json)

        seen_visuals: set[str] = set()
        for idx, visual in enumerate(page.visuals):
            if visual.id in seen_visuals:
                raise ValueError(f"Duplicate PBIR visual id '{visual.id}' on page '{page.id}'")
            seen_visuals.add(visual.id)
            v_dir = _safe_child_dir(v_root, visual.id, "visual")
            v_dir.mkdir(parents=True, exist_ok=True)
            v_json = v_dir / "visual.json"
            v_json.write_text(
                json.dumps(_build_visual_json(visual, z_index=idx, tab_order=idx), indent=2) + "\n",
                encoding="utf-8",
            )
            written.append(v_json)

    return written
