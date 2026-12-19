"""AST-based SQL query validator powered by DuckDB's native C++ parser (`json_serialize_sql`).

Rejects multi-statement queries, non-SELECT statements, SELECT *, unauthorized tables,
system catalogs, file-reading table functions, and unauthorized column references.
"""

from __future__ import annotations

import json
from typing import Any

import duckdb
from pydantic import BaseModel, Field

from csv_to_pbip.governance_fw.policy_config import QuerySecurityConfig

SYSTEM_CATALOG_SCHEMAS = frozenset(
    {"information_schema", "pg_catalog", "main_meta", "sqlite_master"}
)
SYSTEM_TABLE_PREFIXES = ("duckdb_", "sqlite_", "pg_", "__governance", "__token", "__vault")
BLOCKED_FUNCTION_PREFIXES = ("duckdb_", "pragma_", "sqlite_")
EXTRA_BLOCKED_FUNCTIONS = frozenset({"read_text", "read_blob", "sniff_csv", "excel"})


class QueryValidationResult(BaseModel):
    """Structured outcome of AST-level SQL validation."""

    valid: bool
    referenced_tables: list[str] = Field(default_factory=list)
    referenced_columns: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


def _walk_ast(
    node: Any,
    *,
    cte_names: set[str],
    tables: set[str],
    columns: list[tuple[str | None, str]],
    functions: set[str],
    has_star: list[bool],
    errors: list[str],
) -> None:
    if isinstance(node, list):
        for item in node:
            _walk_ast(
                item,
                cte_names=cte_names,
                tables=tables,
                columns=columns,
                functions=functions,
                has_star=has_star,
                errors=errors,
            )
        return
    if not isinstance(node, dict):
        return

    node_class = node.get("class")
    node_type = node.get("type")

    if node_type == "STAR" or node_class == "STAR":
        has_star.append(True)

    # Track CTE names so valid CTE references are not flagged as unknown base tables
    cte_map = node.get("cte_map", {})
    if isinstance(cte_map, dict):
        for entry in cte_map.get("map", []):
            if isinstance(entry, dict) and isinstance(entry.get("key"), str):
                cte_names.add(entry["key"].lower())

    if node_type == "BASE_TABLE":
        schema = str(node.get("schema_name", "") or "").lower()
        t_name = str(node.get("table_name", "") or "")
        t_low = t_name.lower()
        if schema in SYSTEM_CATALOG_SCHEMAS or t_low.startswith(SYSTEM_TABLE_PREFIXES):
            errors.append(f"Access to system/internal table '{t_name}' is forbidden.")
        elif t_low and t_low not in cte_names:
            tables.add(t_low)

    if node_type in ("TABLE_FUNCTION", "FUNCTION"):
        fn_name = str(node.get("function_name", "") or "").lower()
        if not fn_name and isinstance(node.get("function"), dict):
            fn_name = str(node["function"].get("function_name", "") or "").lower()
        if fn_name:
            functions.add(fn_name)

    if node_type == "COLUMN_REF" and isinstance(node.get("column_names"), list):
        parts = [str(p) for p in node["column_names"] if isinstance(p, str)]
        if len(parts) == 1:
            columns.append((None, parts[0]))
        elif len(parts) >= 2:
            columns.append((parts[-2].lower(), parts[-1]))

    for value in node.values():
        _walk_ast(
            value,
            cte_names=cte_names,
            tables=tables,
            columns=columns,
            functions=functions,
            has_star=has_star,
            errors=errors,
        )


def validate_sql_query(
    sql: str,
    *,
    approved_columns_by_table: dict[str, set[str]],
    config: QuerySecurityConfig | None = None,
) -> QueryValidationResult:
    """Parse SQL with DuckDB's C++ AST serializer and validate strictly against allow-lists."""
    sec_cfg = config or QuerySecurityConfig()
    stripped = sql.strip()
    if not stripped:
        return QueryValidationResult(valid=False, errors=["SQL query must not be empty."])

    con = duckdb.connect(":memory:")
    try:
        raw = con.execute("SELECT json_serialize_sql(?)", [stripped]).fetchone()
    except duckdb.Error as exc:
        return QueryValidationResult(valid=False, errors=[f"SQL parse failed: {exc}"])
    finally:
        con.close()

    if raw is None or not isinstance(raw[0], str):
        return QueryValidationResult(valid=False, errors=["Unable to serialize SQL AST."])

    ast: dict[str, Any] = json.loads(raw[0])
    if ast.get("error"):
        return QueryValidationResult(
            valid=False,
            errors=[f"SQL syntax/structure rejected: {ast.get('error_message', 'invalid SQL')}"],
        )

    statements = ast.get("statements", [])
    if len(statements) != 1:
        return QueryValidationResult(
            valid=False,
            errors=[f"Exactly 1 SELECT statement is required (got {len(statements)})."],
        )

    stmt = statements[0]
    node = stmt.get("node", {})
    if not isinstance(node, dict) or node.get("type") not in ("SELECT_NODE", "SET_OPERATION_NODE"):
        return QueryValidationResult(
            valid=False,
            errors=[f"Only SELECT queries are permitted (got {node.get('type')})."],
        )

    errors: list[str] = []
    tables: set[str] = set()
    columns: list[tuple[str | None, str]] = []
    functions: set[str] = set()
    has_star: list[bool] = []
    cte_names: set[str] = set()

    _walk_ast(
        stmt,
        cte_names=cte_names,
        tables=tables,
        columns=columns,
        functions=functions,
        has_star=has_star,
        errors=errors,
    )

    if has_star and not sec_cfg.allow_select_star:
        errors.append("SELECT * / wildcard projections are forbidden.")

    blocked_fns = {fn.lower() for fn in sec_cfg.blocked_table_functions} | EXTRA_BLOCKED_FUNCTIONS
    errors.extend(
        f"Table/external function '{fn}' is forbidden."
        for fn in sorted(functions)
        if fn in blocked_fns or fn.startswith(BLOCKED_FUNCTION_PREFIXES)
    )

    approved_tables = {
        t.lower(): {c.lower() for c in cols} for t, cols in approved_columns_by_table.items()
    }
    if not tables:
        errors.append("Query must reference at least one approved view/table.")
    errors.extend(
        f"Unauthorized table '{tbl}'." for tbl in sorted(tables) if tbl not in approved_tables
    )

    # Union of allowed columns across referenced approved tables for unqualified column refs
    all_allowed_cols: set[str] = set()
    for tbl in tables:
        all_allowed_cols.update(approved_tables.get(tbl, set()))

    ref_cols_out: list[str] = []
    for tbl_qual, col_name in columns:
        ref_cols_out.append(f"{tbl_qual}.{col_name}" if tbl_qual else col_name)
        c_low = col_name.lower()
        if tbl_qual is not None:
            if tbl_qual in cte_names:
                continue
            if tbl_qual not in approved_tables:
                errors.append(f"Unauthorized column qualifier '{tbl_qual}.{col_name}'.")
            elif c_low not in approved_tables[tbl_qual]:
                errors.append(f"Unauthorized column '{tbl_qual}.{col_name}'.")
        elif c_low not in all_allowed_cols:
            errors.append(f"Unauthorized column '{col_name}'.")

    return QueryValidationResult(
        valid=len(errors) == 0,
        referenced_tables=sorted(tables),
        referenced_columns=sorted(set(ref_cols_out)),
        errors=errors,
    )
