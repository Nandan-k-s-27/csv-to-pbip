"""TMDL structural parser and round-trip validator against ModelSpec."""

from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, Field

from csv_to_pbip.specs.model import ModelSpec


class TmdlParseResult(BaseModel):
    """Parsed summary and validation errors from a SemanticModel/definition folder."""

    passed: bool
    tables_found: list[str] = Field(default_factory=list)
    columns_by_table: dict[str, list[str]] = Field(default_factory=dict)
    measures_by_table: dict[str, list[str]] = Field(default_factory=dict)
    relationships_found: list[str] = Field(default_factory=list)
    has_source_path_param: bool = False
    errors: list[str] = Field(default_factory=list)


_VALID_TMDL_DATA_TYPES = frozenset({"int64", "double", "decimal", "string", "boolean", "dateTime"})


def _unquote(raw: str) -> str:
    s = raw.strip()
    if s.startswith("'") and s.endswith("'") and len(s) >= 2:
        return s[1:-1].replace("''", "'")
    return s


def parse_and_validate_tmdl(
    semantic_model_dir: Path,
    expected_model: ModelSpec | None = None,
) -> TmdlParseResult:
    """Parse generated TMDL files and verify structure (and round-trip against ModelSpec)."""
    defn_dir = semantic_model_dir / "definition"
    if not defn_dir.is_dir():
        return TmdlParseResult(passed=False, errors=[f"Missing definition dir: {defn_dir}"])

    errors: list[str] = [
        f"Missing required TMDL file: {req}"
        for req in ("database.tmdl", "model.tmdl", "expressions.tmdl")
        if not (defn_dir / req).is_file()
    ]

    # Check database.tmdl quoting (unquoted names with spaces crash Power BI Desktop)
    db_path = defn_dir / "database.tmdl"
    if db_path.is_file():
        first_line = next(
            (ln for ln in db_path.read_text(encoding="utf-8").splitlines() if ln.strip()),
            "",
        )
        if first_line.startswith("database "):
            raw_db = first_line[len("database ") :].strip()
            if not (raw_db.startswith("'") and raw_db.endswith("'")) and " " in raw_db:
                errors.append(f"database.tmdl: unquoted database name with spaces '{raw_db}'")

    # Check expressions.tmdl for SourcePath parameter
    has_source_path = False
    expr_path = defn_dir / "expressions.tmdl"
    if expr_path.is_file():
        expr_text = expr_path.read_text(encoding="utf-8")
        has_source_path = "expression SourcePath" in expr_text
        if not has_source_path:
            errors.append("expressions.tmdl missing SourcePath parameter")

    # Check model.tmdl ref table declarations
    ref_tables: list[str] = []
    model_path = defn_dir / "model.tmdl"
    if model_path.is_file():
        for line in model_path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^ref table (.+)$", line.strip())
            if m:
                ref_tables.append(_unquote(m.group(1)))

    # Parse tables/*.tmdl
    tables_dir = defn_dir / "tables"
    tables_found: list[str] = []
    columns_by_table: dict[str, list[str]] = {}
    measures_by_table: dict[str, list[str]] = {}

    if not tables_dir.is_dir():
        errors.append("Missing tables/ directory")
    else:
        for tmdl_file in sorted(tables_dir.glob("*.tmdl")):
            content = tmdl_file.read_text(encoding="utf-8")
            lines = content.splitlines()
            current_table: str | None = None
            current_col: str | None = None
            key_cols_in_table: list[str] = []
            for idx, line in enumerate(lines, start=1):
                if not line.strip() or line.lstrip().startswith("///"):
                    continue
                # Verify tab indentation (TMDL requires consistent tabs, no leading spaces before tabs)
                if line.startswith(" ") and not line.lstrip().startswith("///"):
                    errors.append(f"{tmdl_file.name}:{idx}: leading spaces instead of tabs")
                if line.startswith("table "):
                    current_table = _unquote(line[len("table ") :])
                    current_col = None
                    if current_table in tables_found:
                        errors.append(f"{tmdl_file.name}:{idx}: duplicate table '{current_table}'")
                    tables_found.append(current_table)
                    columns_by_table.setdefault(current_table, [])
                    measures_by_table.setdefault(current_table, [])
                elif line.startswith("\tcolumn ") and current_table is not None:
                    col_name = _unquote(line[len("\tcolumn ") :])
                    current_col = col_name
                    if col_name in columns_by_table[current_table]:
                        errors.append(
                            f"{tmdl_file.name}:{idx}: duplicate column '{col_name}' in '{current_table}'"
                        )
                    columns_by_table[current_table].append(col_name)
                elif line.startswith("\tmeasure ") and current_table is not None:
                    current_col = None
                    m_part = line[len("\tmeasure ") :].split("=", 1)[0]
                    measures_by_table[current_table].append(_unquote(m_part))
                elif line.startswith("\t\tdataType:") and current_table is not None and current_col is not None:
                    dt_val = line.split(":", 1)[1].strip()
                    if dt_val not in _VALID_TMDL_DATA_TYPES:
                        errors.append(
                            f"{tmdl_file.name}:{idx}: invalid TMDL dataType '{dt_val}' on "
                            f"'{current_table}[{current_col}]'"
                        )
                elif line.strip() == "isKey" and current_table is not None and current_col is not None:
                    key_cols_in_table.append(current_col)

            if current_table is not None and len(key_cols_in_table) > 1:
                errors.append(
                    f"{tmdl_file.name}: table '{current_table}' has multiple isKey columns "
                    f"{key_cols_in_table}; Power BI allows at most 1"
                )
            if current_table is None:
                errors.append(f"{tmdl_file.name}: no 'table' declaration found")

    errors.extend(f"model.tmdl references missing table: {rt}" for rt in ref_tables if rt not in tables_found)

    # Parse relationships.tmdl and verify fromColumn / toColumn exist + active uniqueness
    relationships_found: list[str] = []
    rel_path = defn_dir / "relationships.tmdl"
    if rel_path.is_file():
        current_rel = ""
        rel_from_tbl = ""
        rel_to_tbl = ""
        rel_is_active = True
        active_pairs: set[tuple[str, str]] = set()

        def _flush_rel() -> None:
            if current_rel and rel_is_active and rel_from_tbl and rel_to_tbl:
                pair = (rel_from_tbl, rel_to_tbl)
                if pair in active_pairs:
                    errors.append(
                        f"Relationship '{current_rel}': multiple active relationships between "
                        f"'{rel_from_tbl}' and '{rel_to_tbl}'"
                    )
                active_pairs.add(pair)

        for raw_line in rel_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line.startswith("relationship "):
                _flush_rel()
                current_rel = _unquote(line[len("relationship ") :])
                rel_from_tbl = ""
                rel_to_tbl = ""
                rel_is_active = True
                relationships_found.append(current_rel)
            elif line.startswith("isActive:"):
                rel_is_active = line.split(":", 1)[1].strip().lower() != "false"
            elif line.startswith(("fromColumn:", "toColumn:")):
                is_from = line.startswith("fromColumn:")
                ref = line.split(":", 1)[1].strip()
                if "." in ref:
                    tbl_part, col_part = ref.rsplit(".", 1)
                    tbl = _unquote(tbl_part)
                    col = _unquote(col_part)
                    if is_from:
                        rel_from_tbl = tbl
                    else:
                        rel_to_tbl = tbl
                    if tbl not in columns_by_table:
                        errors.append(f"Relationship '{current_rel}' references missing table '{tbl}'")
                    elif col not in columns_by_table[tbl]:
                        errors.append(
                            f"Relationship '{current_rel}' references missing column '{tbl}.{col}'"
                        )
        _flush_rel()

    # Round-trip comparison against ModelSpec
    if expected_model is not None:
        expected_tables = {t.name for t in expected_model.tables}
        missing_tables = expected_tables - set(tables_found)
        if missing_tables:
            errors.append(f"Missing expected tables in TMDL: {sorted(missing_tables)}")
        for t in expected_model.tables:
            exp_cols = {c.name for c in t.columns}
            got_cols = set(columns_by_table.get(t.name, []))
            if exp_cols != got_cols:
                errors.append(
                    f"Table '{t.name}' columns mismatch: missing={sorted(exp_cols - got_cols)}, extra={sorted(got_cols - exp_cols)}"
                )
        exp_rels = {r.name for r in expected_model.relationships}
        got_rels = set(relationships_found)
        if exp_rels != got_rels:
            errors.append(
                f"Relationships mismatch: missing={sorted(exp_rels - got_rels)}, "
                f"extra={sorted(got_rels - exp_rels)}"
            )

    return TmdlParseResult(
        passed=len(errors) == 0,
        tables_found=tables_found,
        columns_by_table=columns_by_table,
        measures_by_table=measures_by_table,
        relationships_found=relationships_found,
        has_source_path_param=has_source_path,
        errors=errors,
    )
