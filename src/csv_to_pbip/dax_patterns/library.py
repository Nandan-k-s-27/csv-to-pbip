"""Parameterized, tested DAX pattern templates (LLM selects patterns, never writes raw DAX)."""

from __future__ import annotations

import math

from csv_to_pbip.compilers.quoting import escape_dax_bracket_name, quote_ident
from csv_to_pbip.specs.measures import MeasureDefinitionSpec, MeasureSetSpec

_SIMPLE_AGG_FN: dict[str, str] = {
    "sum": "SUM",
    "average": "AVERAGE",
    "min": "MIN",
    "max": "MAX",
    "distinct_count": "DISTINCTCOUNT",
}
_PERIOD_FN: dict[str, str] = {
    "mtd": "TOTALMTD",
    "qtd": "TOTALQTD",
    "ytd": "TOTALYTD",
}


def _require(val: str | None, field: str, pattern: str) -> str:
    if not val:
        raise ValueError(f"DAX pattern '{pattern}' requires '{field}'.")
    return val


def _latest_date_expr(measure: str, date_col: str) -> str:
    return (
        f"MAXX(FILTER(VALUES('Dim Date'[{date_col}]), "
        f"NOT(ISBLANK([{measure}]))), 'Dim Date'[{date_col}])"
    )


def _time_intel_period_fn(fn_name: str, measure: str, date_col: str) -> str:
    """Build a period-to-date DAX measure anchored to the latest data date when unfiltered."""
    return (
        f"IF(ISFILTERED('Dim Date'), {fn_name}([{measure}], 'Dim Date'[{date_col}]), "
        f"VAR _LatestDate = {_latest_date_expr(measure, date_col)} "
        f"RETURN IF(ISBLANK(_LatestDate), BLANK(), "
        f"CALCULATE({fn_name}([{measure}], 'Dim Date'[{date_col}]), 'Dim Date'[{date_col}] <= _LatestDate)))"
    )


def compile_measure(spec: MeasureDefinitionSpec, allow_custom_dax: bool = False) -> str:
    """Compile a MeasureDefinitionSpec into a deterministic DAX expression."""
    p = spec.pattern

    if p in _SIMPLE_AGG_FN:
        t = quote_ident(_require(spec.base_table, "base_table", p))
        c = escape_dax_bracket_name(_require(spec.column, "column", p))
        return f"{_SIMPLE_AGG_FN[p]}({t}[{c}])"

    if p == "row_count":
        t = quote_ident(_require(spec.base_table, "base_table", p))
        return f"COUNTROWS({t})"

    if p in _PERIOD_FN:
        m = escape_dax_bracket_name(_require(spec.numerator_measure, "numerator_measure", p))
        d_col = escape_dax_bracket_name(spec.date_column or "Date")
        return _time_intel_period_fn(_PERIOD_FN[p], m, d_col)

    if p == "prior_year":
        m = escape_dax_bracket_name(_require(spec.numerator_measure, "numerator_measure", p))
        d_col = escape_dax_bracket_name(spec.date_column or "Date")
        return (
            f"IF(ISFILTERED('Dim Date'), CALCULATE([{m}], SAMEPERIODLASTYEAR('Dim Date'[{d_col}])), "
            f"VAR _LatestDate = {_latest_date_expr(m, d_col)} "
            f"RETURN IF(ISBLANK(_LatestDate), BLANK(), "
            f"CALCULATE([{m}], DATESBETWEEN('Dim Date'[{d_col}], DATE(YEAR(_LatestDate) - 1, 1, 1), EDATE(_LatestDate, -12)))))"
        )

    if p == "yoy_pct":
        m = escape_dax_bracket_name(_require(spec.numerator_measure, "numerator_measure", p))
        d_col = escape_dax_bracket_name(spec.date_column or "Date")
        return (
            f"IF(ISFILTERED('Dim Date'), "
            f"VAR CurrentVal = [{m}] "
            f"VAR PriorVal = CALCULATE([{m}], SAMEPERIODLASTYEAR('Dim Date'[{d_col}])) "
            f"RETURN DIVIDE(CurrentVal - PriorVal, PriorVal, BLANK()), "
            f"VAR _LatestDate = {_latest_date_expr(m, d_col)} "
            f"VAR CurrentVal = IF(ISBLANK(_LatestDate), BLANK(), "
            f"CALCULATE([{m}], DATESBETWEEN('Dim Date'[{d_col}], DATE(YEAR(_LatestDate), 1, 1), _LatestDate))) "
            f"VAR PriorVal = IF(ISBLANK(_LatestDate), BLANK(), "
            f"CALCULATE([{m}], DATESBETWEEN('Dim Date'[{d_col}], DATE(YEAR(_LatestDate) - 1, 1, 1), EDATE(_LatestDate, -12)))) "
            f"RETURN DIVIDE(CurrentVal - PriorVal, PriorVal, BLANK()))"
        )

    if p == "rolling_12m":
        m = escape_dax_bracket_name(_require(spec.numerator_measure, "numerator_measure", p))
        d_col = escape_dax_bracket_name(spec.date_column or "Date")
        return (
            f"IF(ISFILTERED('Dim Date'), "
            f"CALCULATE([{m}], DATESINPERIOD('Dim Date'[{d_col}], MAX('Dim Date'[{d_col}]), -12, MONTH)), "
            f"VAR _LatestDate = {_latest_date_expr(m, d_col)} "
            f"RETURN IF(ISBLANK(_LatestDate), BLANK(), "
            f"CALCULATE([{m}], DATESINPERIOD('Dim Date'[{d_col}], _LatestDate, -12, MONTH))))"
        )

    if p == "ratio":
        num = escape_dax_bracket_name(_require(spec.numerator_measure, "numerator_measure", p))
        den = escape_dax_bracket_name(_require(spec.denominator_measure, "denominator_measure", p))
        return f"DIVIDE([{num}], [{den}], 0)"

    if p == "pct_of_total":
        m = escape_dax_bracket_name(_require(spec.numerator_measure, "numerator_measure", p))
        cat_t = quote_ident(_require(spec.category_table, "category_table", p))
        dim_c = escape_dax_bracket_name(_require(spec.dimension_column, "dimension_column", p))
        return f"DIVIDE([{m}], CALCULATE([{m}], ALLSELECTED({cat_t}[{dim_c}])), 0)"

    if p == "rank_top_n":
        m = escape_dax_bracket_name(_require(spec.numerator_measure, "numerator_measure", p))
        cat_t = quote_ident(_require(spec.category_table, "category_table", p))
        dim_c = escape_dax_bracket_name(_require(spec.dimension_column, "dimension_column", p))
        return f"RANKX(ALLSELECTED({cat_t}[{dim_c}]), [{m}], , DESC, Dense)"

    if p == "avg_duration_hours":
        t = quote_ident(_require(spec.base_table, "base_table", p))
        s_col = escape_dax_bracket_name(_require(spec.start_date_column, "start_date_column", p))
        e_col = escape_dax_bracket_name(_require(spec.end_date_column, "end_date_column", p))
        return (
            f"AVERAGEX("
            f"FILTER({t}, NOT(ISBLANK({t}[{s_col}])) && NOT(ISBLANK({t}[{e_col}]))), "
            f"DATEDIFF({t}[{s_col}], {t}[{e_col}], HOUR))"
        )

    if p == "sla_pct":
        t = quote_ident(_require(spec.base_table, "base_table", p))
        s_col = escape_dax_bracket_name(_require(spec.start_date_column, "start_date_column", p))
        e_col = escape_dax_bracket_name(_require(spec.end_date_column, "end_date_column", p))
        sla = spec.sla_hours if spec.sla_hours is not None else 48.0
        if not math.isfinite(sla) or sla <= 0:
            raise ValueError(f"sla_hours must be a positive finite number, got {sla!r}.")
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
    return [
        (m, compile_measure(m, allow_custom_dax=allow_custom_dax)) for m in measure_set.measures
    ]
