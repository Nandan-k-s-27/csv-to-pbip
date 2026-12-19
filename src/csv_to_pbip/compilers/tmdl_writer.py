"""Deterministic Jinja2 compiler from ModelSpec (+ MeasureSetSpec) to TMDL."""

from __future__ import annotations

import json
import shutil
import uuid
from pathlib import Path

from jinja2 import Environment, StrictUndefined

from csv_to_pbip.compilers.m_query import build_source_path_expression, build_table_m_partition
from csv_to_pbip.compilers.quoting import quote_ident, safe_filename, single_line
from csv_to_pbip.specs.measures import MeasureDefinitionSpec
from csv_to_pbip.specs.model import ModelSpec

DEFINITION_PBISM_SCHEMA = "https://developer.microsoft.com/json-schemas/fabric/item/semanticModel/definitionProperties/1.0.0/schema.json"


def _indent_dax(expr: str) -> str:
    return "\n\t\t".join(expr.splitlines())


def _stable_guid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"csv-to-pbip:{seed}"))


DATABASE_TMDL_TMPL = """database {{ quote_name(model_name) }}
\tcompatibilityLevel: 1567
"""

MODEL_TMDL_TMPL = """model Model
\tculture: {{ culture }}
\tdefaultPowerBIDataSourceVersion: powerBI_V3

{% for table in tables %}ref table {{ quote_name(table.name) }}
{% endfor %}"""

EXPRESSIONS_TMDL_TMPL = """expression SourcePath = {{ source_path_expr }}
\tlineageTag: {{ stable_guid("expr:SourcePath") }}
"""

RELATIONSHIPS_TMDL_TMPL = """{% for rel in relationships %}relationship {{ quote_name(rel.name) }}
\tfromColumn: {{ quote_name(rel.from_table) }}.{{ quote_name(rel.from_column) }}
\ttoColumn: {{ quote_name(rel.to_table) }}.{{ quote_name(rel.to_column) }}
{% if not rel.is_active %}\tisActive: false
{% endif %}\tcrossFilteringBehavior: {{ rel.cross_filtering_behavior }}

{% endfor %}"""

TABLE_TMDL_TMPL = """{% if table.description %}/// {{ single_line(table.description) }}
{% endif %}table {{ quote_name(table.name) }}
\tlineageTag: {{ stable_guid("table:" + table.name) }}
{% if table.is_date_table %}\tdataCategory: Time
{% endif %}
{% for m in measures %}{% if m.description %}\t/// {{ single_line(m.description) }}
{% endif %}\tmeasure {{ quote_name(m.name) }} = {{ indent_dax(m.dax) }}
{% if m.format_string %}\t\tformatString: {{ single_line(m.format_string) }}
{% endif %}{% if m.display_folder %}\t\tdisplayFolder: {{ single_line(m.display_folder) }}
{% endif %}\t\tlineageTag: {{ stable_guid("measure:" + table.name + ":" + m.name) }}

{% endfor %}{% for col in table.columns %}{% if col.description %}\t/// {{ single_line(col.description) }}
{% endif %}\tcolumn {{ quote_name(col.name) }}
\t\tdataType: {{ col.data_type }}
{% if col.is_key %}\t\tisKey
{% endif %}{% if col.is_hidden %}\t\tisHidden
{% endif %}\t\tsummarizeBy: {{ col.summarize_by }}
{% if col.format_string %}\t\tformatString: {{ single_line(col.format_string) }}
{% endif %}{% if col.data_category %}\t\tdataCategory: {{ single_line(col.data_category) }}
{% endif %}{% if col.sort_by_column %}\t\tsortByColumn: {{ quote_name(col.sort_by_column) }}
{% endif %}\t\tsourceColumn: {{ quote_name(col.source_column) }}
\t\tlineageTag: {{ stable_guid("col:" + table.name + ":" + col.name) }}

{% endfor %}{% for h in table.hierarchies %}\thierarchy {{ quote_name(h.name) }}
\t\tlineageTag: {{ stable_guid("hier:" + table.name + ":" + h.name) }}

{% for lvl in h.levels %}\t\tlevel {{ quote_name(lvl.name) }}
\t\t\tlineageTag: {{ stable_guid("lvl:" + table.name + ":" + h.name + ":" + lvl.name) }}
\t\t\tcolumn: {{ quote_name(lvl.column) }}

{% endfor %}{% endfor %}\tpartition {{ quote_name(table.name) }} = m
\t\tmode: import
\t\tsource =
{% for line in partition_lines %}\t\t\t{{ line }}
{% endfor %}"""


_JINJA_ENV = Environment(undefined=StrictUndefined, keep_trailing_newline=True)
_JINJA_ENV.globals["quote_name"] = quote_ident
_JINJA_ENV.globals["stable_guid"] = _stable_guid
_JINJA_ENV.globals["single_line"] = single_line
_JINJA_ENV.globals["indent_dax"] = _indent_dax
_COMPILED_TEMPLATES = {
    "database": _JINJA_ENV.from_string(DATABASE_TMDL_TMPL),
    "model": _JINJA_ENV.from_string(MODEL_TMDL_TMPL),
    "expressions": _JINJA_ENV.from_string(EXPRESSIONS_TMDL_TMPL),
    "relationships": _JINJA_ENV.from_string(RELATIONSHIPS_TMDL_TMPL),
    "table": _JINJA_ENV.from_string(TABLE_TMDL_TMPL),
}


def _render(template_key: str, **ctx: object) -> str:
    return _COMPILED_TEMPLATES[template_key].render(**ctx)


def compile_semantic_model(
    model_spec: ModelSpec,
    semantic_model_dir: Path,
    compiled_measures: list[tuple[MeasureDefinitionSpec, str]] | None = None,
    source_format: str = "parquet",
) -> list[Path]:
    """Compile ModelSpec (and optional compiled DAX measures) into a SemanticModel folder."""
    defn_dir = semantic_model_dir / "definition"
    tables_dir = defn_dir / "tables"
    if tables_dir.exists():
        shutil.rmtree(tables_dir)
    tables_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    pbism_path = semantic_model_dir / "definition.pbism"
    pbism_path.write_text(
        json.dumps({"$schema": DEFINITION_PBISM_SCHEMA, "version": "4.2"}, indent=2) + "\n",
        encoding="utf-8",
    )
    written.append(pbism_path)

    db_path = defn_dir / "database.tmdl"
    db_path.write_text(_render("database", model_name=model_spec.model_name), encoding="utf-8")
    written.append(db_path)

    model_path = defn_dir / "model.tmdl"
    model_path.write_text(
        _render("model", culture=model_spec.culture, tables=model_spec.tables),
        encoding="utf-8",
    )
    written.append(model_path)

    expr_path = defn_dir / "expressions.tmdl"
    expr_path.write_text(
        _render(
            "expressions",
            source_path_expr=build_source_path_expression(model_spec.source_path_default),
        ),
        encoding="utf-8",
    )
    written.append(expr_path)

    if model_spec.relationships:
        rel_path = defn_dir / "relationships.tmdl"
        rel_path.write_text(
            _render("relationships", relationships=model_spec.relationships),
            encoding="utf-8",
        )
        written.append(rel_path)
    elif (defn_dir / "relationships.tmdl").exists():
        (defn_dir / "relationships.tmdl").unlink()

    measures_by_table: dict[str, list[dict[str, str]]] = {}
    if compiled_measures:
        for m_spec, dax_expr in compiled_measures:
            measures_by_table.setdefault(m_spec.table, []).append(
                {
                    "name": m_spec.name,
                    "dax": dax_expr,
                    "format_string": m_spec.format_string,
                    "display_folder": m_spec.display_folder,
                    "description": m_spec.description,
                }
            )

    seen_filenames: dict[str, str] = {}
    for table in model_spec.tables:
        m_lines = build_table_m_partition(table, source_format=source_format).splitlines()
        file_stem = safe_filename(table.name)
        lower_stem = file_stem.lower()
        if lower_stem in seen_filenames:
            raise ValueError(
                f"Table filename collision between '{seen_filenames[lower_stem]}' and "
                f"'{table.name}' (both map to '{file_stem}.tmdl')."
            )
        seen_filenames[lower_stem] = table.name
        t_path = tables_dir / f"{file_stem}.tmdl"
        t_path.write_text(
            _render(
                "table",
                table=table,
                measures=measures_by_table.get(table.name, []),
                partition_lines=m_lines,
            ),
            encoding="utf-8",
        )
        written.append(t_path)

    return written


__all__ = ["compile_semantic_model"]
