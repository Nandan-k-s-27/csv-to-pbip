"""Static DAX linter for compiled measures."""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

from csv_to_pbip.specs.measures import MeasureDefinitionSpec
from csv_to_pbip.specs.model import ModelSpec

TABLE_COL_RE = re.compile(r"(?:'((?:''|[^'])+)'|([A-Za-z_][A-Za-z0-9_]*))\[((?:\]\]|[^\]])+)\]")
MEASURE_REF_RE = re.compile(r"(?<![A-Za-z0-9_'])\[((?:\]\]|[^\]])+)\]")
STRING_OR_COMMENT_RE = re.compile(r'"(?:""|[^"])*"|//[^\n]*|/\*[\s\S]*?\*/')


def _strip_strings_and_comments(expr: str) -> str:
    """Remove DAX string literals and // or /* */ comments for static analysis."""
    return STRING_OR_COMMENT_RE.sub(" ", expr)


class DaxLintResult(BaseModel):
    """Result of linting a compiled measure set."""

    passed: bool
    total_measures: int
    passed_measures: int
    errors: list[str] = Field(default_factory=list)


def _has_balanced_delimiters(expr: str) -> bool:
    # Unclosed double quote leaves a stray quote after stripping valid literals/comments.
    cleaned = _strip_strings_and_comments(expr)
    if '"' in cleaned:
        return False
    parens = 0
    in_brackets = False
    i = 0
    while i < len(cleaned):
        ch = cleaned[i]
        if in_brackets:
            if ch == "]":
                if i + 1 < len(cleaned) and cleaned[i + 1] == "]":
                    i += 2
                    continue
                in_brackets = False
        elif ch == "(":
            parens += 1
        elif ch == ")":
            parens -= 1
            if parens < 0:
                return False
        elif ch == "[":
            in_brackets = True
        elif ch == "]":
            return False
        i += 1
    return parens == 0 and not in_brackets


def _has_raw_division(cleaned_expr: str) -> bool:
    """Detect '/' division operator in DAX with string literals and comments stripped."""
    return "/" in cleaned_expr


def lint_compiled_measures(
    compiled: list[tuple[MeasureDefinitionSpec, str]],
    model: ModelSpec,
    allow_custom_dax: bool = False,
) -> DaxLintResult:
    """Lint all compiled DAX measures against naming, syntax, and ModelSpec references."""
    errors: list[str] = []
    seen_names: set[str] = set()
    measure_names = {m.name for m, _ in compiled}
    table_cols: dict[str, set[str]] = {t.name: {c.name for c in t.columns} for t in model.tables}
    deps: dict[str, list[str]] = {}
    passed_count = 0

    for spec, dax in compiled:
        m_errors: list[str] = []

        # 1. Naming rules
        if not spec.name or spec.name != spec.name.strip():
            m_errors.append(
                f"Measure '{spec.name}': invalid leading/trailing whitespace or empty name"
            )
        if spec.name in seen_names:
            m_errors.append(f"Measure '{spec.name}': duplicate measure name")
        seen_names.add(spec.name)

        # 2. Custom DAX gate
        if spec.pattern == "custom_dax" and not allow_custom_dax:
            m_errors.append(f"Measure '{spec.name}': custom_dax is not allowed")

        dax_cleaned = _strip_strings_and_comments(dax)

        # 3. Balanced delimiters
        if not _has_balanced_delimiters(dax):
            m_errors.append(f"Measure '{spec.name}': unbalanced parentheses, brackets, or quotes")

        # 4. No raw '/' operator
        if _has_raw_division(dax_cleaned):
            m_errors.append(f"Measure '{spec.name}': raw '/' operator forbidden; use DIVIDE()")

        # 5. Table[Column] reference resolution
        for match in TABLE_COL_RE.finditer(dax_cleaned):
            t_name = (match.group(1) or match.group(2)).replace("''", "'")
            c_name = match.group(3).replace("]]", "]")
            if t_name not in table_cols:
                m_errors.append(f"Measure '{spec.name}': unknown table '{t_name}'")
            elif c_name not in table_cols[t_name]:
                m_errors.append(f"Measure '{spec.name}': unknown column '{t_name}[{c_name}]'")

        # 6. [Measure] reference resolution (strip validated Table[Column] spans first so
        # brackets inside column names like [Rev [USD]]] are never misread as measure refs).
        dax_for_measures = TABLE_COL_RE.sub(" ", dax_cleaned)
        refs: list[str] = []
        for match in MEASURE_REF_RE.finditer(dax_for_measures):
            ref_m = match.group(1).replace("]]", "]")
            refs.append(ref_m)
            if ref_m not in measure_names:
                m_errors.append(f"Measure '{spec.name}': unknown measure reference '[{ref_m}]'")
        deps[spec.name] = [r for r in refs if r in measure_names]

        if not m_errors:
            passed_count += 1
        errors.extend(m_errors)

    # 7. Circular measure reference check
    visiting: set[str] = set()
    visited: set[str] = set()
    cycle_errors: set[str] = set()

    def _dfs(node: str) -> None:
        if node in visiting:
            cycle_errors.add(f"Measure '{node}': circular measure dependency detected")
            return
        if node in visited:
            return
        visiting.add(node)
        for nxt in deps.get(node, ()):
            _dfs(nxt)
        visiting.remove(node)
        visited.add(node)

    for m_name in deps:
        _dfs(m_name)
    errors.extend(sorted(cycle_errors))

    return DaxLintResult(
        passed=len(errors) == 0,
        total_measures=len(compiled),
        passed_measures=passed_count,
        errors=errors,
    )
