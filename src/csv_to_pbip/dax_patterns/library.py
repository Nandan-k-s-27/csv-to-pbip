"""Parameterized, tested DAX pattern templates (LLM selects patterns, never writes raw DAX)."""

from __future__ import annotations

from csv_to_pbip.specs.measures import MeasureDefinitionSpec, MeasureSetSpec


def _qt(table_name: str) -> str:
    """Quote a DAX table reference if it contains spaces or special chars."""
    if any(ch in table_name for ch in (" ", "-", ".", "/", "(", ")")):
        escaped = table_name.replace("'", "''")
        return f"'{escaped}'"
    return table_name


def _require(val: str | None, field: str, pattern: str) -> str:
    if not val:
        raise ValueError(f"DAX pattern '{pattern}' requires '{field}'.")
    return val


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

    if p == "mtd":
        m = _require(spec.numerator_measure, "numerator_measure", p)
        d_col = spec.date_column or "Date"
        return (
            f"IF(ISFILTERED('Dim Date'), TOTALMTD([{m}], 'Dim Date'[{d_col}]), "
            f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{d_col}]), NOT(ISBLANK([{m}]))), 'Dim Date'[{d_col}]) "
            f"RETURN CALCULATE(TOTALMTD([{m}], 'Dim Date'[{d_col}]), 'Dim Date'[{d_col}] <= _LatestDate))"
        )

    if p == "qtd":
        m = _require(spec.numerator_measure, "numerator_measure", p)
        d_col = spec.date_column or "Date"
        return (
            f"IF(ISFILTERED('Dim Date'), TOTALQTD([{m}], 'Dim Date'[{d_col}]), "
            f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{d_col}]), NOT(ISBLANK([{m}]))), 'Dim Date'[{d_col}]) "
            f"RETURN CALCULATE(TOTALQTD([{m}], 'Dim Date'[{d_col}]), 'Dim Date'[{d_col}] <= _LatestDate))"
        )

    if p == "ytd":
        m = _require(spec.numerator_measure, "numerator_measure", p)
        d_col = spec.date_column or "Date"
        return (
            f"IF(ISFILTERED('Dim Date'), TOTALYTD([{m}], 'Dim Date'[{d_col}]), "
            f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{d_col}]), NOT(ISBLANK([{m}]))), 'Dim Date'[{d_col}]) "
            f"RETURN CALCULATE(TOTALYTD([{m}], 'Dim Date'[{d_col}]), 'Dim Date'[{d_col}] <= _LatestDate))"
        )

    if p == "prior_year":
        m = _require(spec.numerator_measure, "numerator_measure", p)
        d_col = spec.date_column or "Date"
        return (
            f"IF(ISFILTERED('Dim Date'), CALCULATE([{m}], SAMEPERIODLASTYEAR('Dim Date'[{d_col}])), "
            f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{d_col}]), NOT(ISBLANK([{m}]))), 'Dim Date'[{d_col}]) "
            f"RETURN CALCULATE(TOTALYTD([{m}], SAMEPERIODLASTYEAR('Dim Date'[{d_col}])), 'Dim Date'[{d_col}] <= _LatestDate))"
        )

    if p == "yoy_pct":
        m = _require(spec.numerator_measure, "numerator_measure", p)
        d_col = spec.date_column or "Date"
        return (
            f"IF(ISFILTERED('Dim Date'), "
            f"VAR CurrentVal = [{m}] "
            f"VAR PriorVal = CALCULATE([{m}], SAMEPERIODLASTYEAR('Dim Date'[{d_col}])) "
            f"RETURN DIVIDE(CurrentVal - PriorVal, PriorVal, BLANK()), "
            f"VAR _LatestDate = MAXX(FILTER(VALUES('Dim Date'[{d_col}]), NOT(ISBLANK([{m}]))), 'Dim Date'[{d_col}]) "
            f"VAR CurrentVal = CALCULATE(TOTALYTD([{m}], 'Dim Date'[{d_col}]), 'Dim Date'[{d_col}] <= _LatestDate) "
            f"VAR PriorVal = CALCULATE(TOTALYTD([{m}], SAMEPERIODLASTYEAR('Dim Date'[{d_col}])), 'Dim Date'[{d_col}] <= _LatestDate) "
            f"RETURN DIVIDE(CurrentVal - PriorVal, PriorVal, BLANK()))"
        )

    if p == "rolling_12m":
        m = _require(spec.numerator_measure, "numerator_measure", p)
        d_col = spec.date_column or "Date"
        return f"CALCULATE([{m}], DATESINPERIOD('Dim Date'[{d_col}], MAX('Dim Date'[{d_col}]), -12, MONTH))"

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
