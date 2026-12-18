"""Parameterized, tested DAX pattern templates (LLM selects patterns, never writes raw DAX)."""

from __future__ import annotations

import re

from csv_to_pbip.specs.measures import MeasureDefinitionSpec, MeasureSetSpec

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _qt(table_name: str) -> str:
    """Quote a DAX table reference if it is not a simple identifier."""
    if not _SAFE_IDENT_RE.fullmatch(table_name):
        escaped = table_name.replace("'", "''")
        return f"'{escaped}'"
    return table_name


def _qc(name: str) -> str:
    """Escape closing brackets inside DAX column or measure references."""
    return name.replace("]", "]]")


def _require(val: str | None, field: str, pattern: str) -> str:
    if not val:
        raise ValueError(f"DAX pattern '{pattern}' requires '{field}'.")
    return val


def _time_intel_period_fn(fn_name: str, measure: str, date_col: str) -> str:
    """Build a period-to-date DAX measure anchored to the latest data date when unfiltered."""
    return (
        f"IF(ISFILTERED('Dim Date'), {fn_name}([{measure}], 'Dim Date'[{date_col}]), "
        f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{date_col}]), NOT(ISBLANK([{measure}]))), 'Dim Date'[{date_col}]) "
        f"RETURN IF(ISBLANK(_LatestDate), BLANK(), "
        f"CALCULATE({fn_name}([{measure}], 'Dim Date'[{date_col}]), 'Dim Date'[{date_col}] <= _LatestDate)))"
    )


def compile_measure(spec: MeasureDefinitionSpec, allow_custom_dax: bool = False) -> str:
    """Compile a MeasureDefinitionSpec into a deterministic DAX expression."""
    p = spec.pattern

    if p == "sum":
        t = _qt(_require(spec.base_table, "base_table", p))
        c = _require(spec.column, "column", p)
        return f"SUM({t}[{c}])"

    if p == "average":
        t = _qt(_require(spec.base_table, "base_table", p))
        c = _require(spec.column, "column", p)
        return f"AVERAGE({t}[{c}])"

    if p == "min":
        t = _qt(_require(spec.base_table, "base_table", p))
        c = _require(spec.column, "column", p)
        return f"MIN({t}[{c}])"

    if p == "max":
        t = _qt(_require(spec.base_table, "base_table", p))
        c = _require(spec.column, "column", p)
        return f"MAX({t}[{c}])"

    if p == "row_count":
        t = _qt(_require(spec.base_table, "base_table", p))
        return f"COUNTROWS({t})"

    if p == "distinct_count":
        t = _qt(_require(spec.base_table, "base_table", p))
        c = _require(spec.column, "column", p)
        return f"DISTINCTCOUNT({t}[{c}])"

    if p in ("mtd", "qtd", "ytd"):
        fn_map = {"mtd": "TOTALMTD", "qtd": "TOTALQTD", "ytd": "TOTALYTD"}
        m = _qc(_require(spec.numerator_measure, "numerator_measure", p))
        d_col = _qc(spec.date_column or "Date")
        return _time_intel_period_fn(fn_map[p], m, d_col)

    if p == "prior_year":
        m = _qc(_require(spec.numerator_measure, "numerator_measure", p))
        d_col = _qc(spec.date_column or "Date")
        return (
            f"IF(ISFILTERED('Dim Date'), CALCULATE([{m}], SAMEPERIODLASTYEAR('Dim Date'[{d_col}])), "
            f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{d_col}]), NOT(ISBLANK([{m}]))), 'Dim Date'[{d_col}]) "
            f"RETURN IF(ISBLANK(_LatestDate), BLANK(), "
            f"CALCULATE([{m}], DATESBETWEEN('Dim Date'[{d_col}], DATE(YEAR(_LatestDate) - 1, 1, 1), EDATE(_LatestDate, -12)))))"
        )

    if p == "yoy_pct":
        m = _qc(_require(spec.numerator_measure, "numerator_measure", p))
        d_col = _qc(spec.date_column or "Date")
        return (
            f"IF(ISFILTERED('Dim Date'), "
            f"VAR CurrentVal = [{m}] "
            f"VAR PriorVal = CALCULATE([{m}], SAMEPERIODLASTYEAR('Dim Date'[{d_col}])) "
            f"RETURN DIVIDE(CurrentVal - PriorVal, PriorVal, BLANK()), "
            f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{d_col}]), NOT(ISBLANK([{m}]))), 'Dim Date'[{d_col}]) "
            f"VAR CurrentVal = IF(ISBLANK(_LatestDate), BLANK(), "
            f"CALCULATE([{m}], DATESBETWEEN('Dim Date'[{d_col}], DATE(YEAR(_LatestDate), 1, 1), _LatestDate))) "
            f"VAR PriorVal = IF(ISBLANK(_LatestDate), BLANK(), "
            f"CALCULATE([{m}], DATESBETWEEN('Dim Date'[{d_col}], DATE(YEAR(_LatestDate) - 1, 1, 1), EDATE(_LatestDate, -12)))) "
            f"RETURN DIVIDE(CurrentVal - PriorVal, PriorVal, BLANK()))"
        )

    if p == "rolling_12m":
        m = _qc(_require(spec.numerator_measure, "numerator_measure", p))
        d_col = _qc(spec.date_column or "Date")
        return (
            f"IF(ISFILTERED('Dim Date'), "
            f"CALCULATE([{m}], DATESINPERIOD('Dim Date'[{d_col}], MAX('Dim Date'[{d_col}]), -12, MONTH)), "
            f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{d_col}]), NOT(ISBLANK([{m}]))), 'Dim Date'[{d_col}]) "
            f"RETURN IF(ISBLANK(_LatestDate), BLANK(), "
            f"CALCULATE([{m}], DATESINPERIOD('Dim Date'[{d_col}], _LatestDate, -12, MONTH))))"
        )

    if p == "ratio":
        num = _require(spec.numerator_measure, "numerator_measure", p)
        den = _require(spec.denominator_measure, "denominator_measure", p)
        return f"DIVIDE([{num}], [{den}], 0)"

    if p == "pct_of_total":
        m = _require(spec.numerator_measure, "numerator_measure", p)
        cat_t = _qt(_require(spec.category_table, "category_table", p))
        dim_c = _require(spec.dimension_column, "dimension_column", p)
        return f"DIVIDE([{m}], CALCULATE([{m}], ALLSELECTED({cat_t}[{dim_c}])), 0)"

    if p == "rank_top_n":
        m = _require(spec.numerator_measure, "numerator_measure", p)
        cat_t = _qt(_require(spec.category_table, "category_table", p))
        dim_c = _require(spec.dimension_column, "dimension_column", p)
        return f"RANKX(ALLSELECTED({cat_t}[{dim_c}]), [{m}], , DESC, Dense)"

    if p == "avg_duration_hours":
        t = _qt(_require(spec.base_table, "base_table", p))
        s_col = _require(spec.start_date_column, "start_date_column", p)
        e_col = _require(spec.end_date_column, "end_date_column", p)
        return (
            f"AVERAGEX("
            f"FILTER({t}, NOT(ISBLANK({t}[{s_col}])) && NOT(ISBLANK({t}[{e_col}]))), "
            f"DATEDIFF({t}[{s_col}], {t}[{e_col}], HOUR))"
        )

    if p == "sla_pct":
        t = _qt(_require(spec.base_table, "base_table", p))
        s_col = _require(spec.start_date_column, "start_date_column", p)
        e_col = _require(spec.end_date_column, "end_date_column", p)
        sla = spec.sla_hours if spec.sla_hours is not None else 48.0
        sla_str = str(int(sla)) if sla.is_integer() else str(sla)
        return (
            f"DIVIDE("
            f"COUNTROWS(FILTER({t}, NOT(ISBLANK({t}[{e_col}])) && DATEDIFF({t}[{s_col}], {t}[{e_col}], HOUR) <= {sla_str})), "
            f"COUNTROWS(FILTER({t}, NOT(ISBLANK({t}[{e_col}])))), "
            f"0)"
        )

    if p == "custom_dax":
        if not allow_custom_dax:
            raise ValueError("custom_dax pattern is disabled unless allow_custom_dax=True.")
        return _require(spec.custom_expression, "custom_expression", p)

    raise ValueError(f"Unsupported DAX pattern: {p}")


def compile_measure_set(
    measure_set: MeasureSetSpec,
    allow_custom_dax: bool = False,
) -> list[tuple[MeasureDefinitionSpec, str]]:
    """Compile all measures in a MeasureSetSpec."""
    return [(m, compile_measure(m, allow_custom_dax=allow_custom_dax)) for m in measure_set.measures]
