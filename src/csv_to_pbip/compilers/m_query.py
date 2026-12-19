"""Power Query M expression generators for portable Parquet/CSV partitions."""

from __future__ import annotations

from pathlib import Path

from csv_to_pbip.specs.model import TableSpec

_TMDL_TO_M_TYPE: dict[str, str] = {
    "int64": "Int64.Type",
    "double": "type number",
    "decimal": "Currency.Type",
    "string": "type text",
    "boolean": "type logical",
    "dateTime": "type datetime",
}


def _escape_m_str(value: str) -> str:
    return value.replace('"', '""')


def build_source_path_expression(default_path: str) -> str:
    """Build the portable SourcePath M parameter expression."""
    escaped = _escape_m_str(default_path)
    return f'"{escaped}" meta [IsParameterQuery=true, Type="Text", IsParameterQueryRequired=true]'


def build_table_m_partition(table: TableSpec, source_format: str = "parquet") -> str:
    """Generate a Power Query M partition expression for a TableSpec."""
    if table.table_kind == "date" and not table.source_file:
        return (
            "let\n"
            "    StartDate = #date(2020, 1, 1),\n"
            "    EndDate = #date(2030, 12, 31),\n"
            "    DayCount = Duration.Days(EndDate - StartDate) + 1,\n"
            "    DateList = List.Dates(StartDate, DayCount, #duration(1, 0, 0, 0)),\n"
            '    ToTable = Table.FromList(DateList, Splitter.SplitByNothing(), {"Date"}),\n'
            '    TypedDate = Table.TransformColumnTypes(ToTable, {{"Date", type date}}),\n'
            '    AddYear = Table.AddColumn(TypedDate, "Year", each Date.Year([Date]), Int64.Type),\n'
            '    AddQuarter = Table.AddColumn(AddYear, "Quarter", each "Q" & Number.ToText(Date.QuarterOfYear([Date])), type text),\n'
            '    AddMonthNum = Table.AddColumn(AddQuarter, "MonthNumber", each Date.Month([Date]), Int64.Type),\n'
            '    AddMonthName = Table.AddColumn(AddMonthNum, "MonthName", each Date.ToText([Date], "MMMM"), type text),\n'
            '    AddYearMonth = Table.AddColumn(AddMonthName, "YearMonth", each Date.ToText([Date], "yyyy-MM"), type text)\n'
            "in\n"
            "    AddYearMonth"
        )

    if table.table_kind == "measures":
        return 'let\n    Source = #table({"_Placeholder"}, {})\nin\n    Source'

    if table.source_file:
        escaped_file = _escape_m_str(table.source_file)
        file_expr = (
            '(if Text.EndsWith(SourcePath, "\\") or Text.EndsWith(SourcePath, "/") '
            f'then SourcePath else SourcePath & (if Text.Contains(SourcePath, "/") then "/" else "\\")) & "{escaped_file}"'
        )
        suffix = Path(table.source_file).suffix.lower()
        effective_format = (
            "parquet" if suffix == ".parquet" else ("tsv" if suffix == ".tsv" else "csv")
        )
    else:
        file_expr = "SourcePath"
        effective_format = source_format

    if effective_format == "parquet":
        loader = f"Parquet.Document(File.Contents({file_expr}))"
    elif effective_format == "tsv":
        loader = f'Csv.Document(File.Contents({file_expr}), [Delimiter="#(tab)", Encoding=65001, QuoteStyle=QuoteStyle.Csv])'
    else:
        loader = f'Csv.Document(File.Contents({file_expr}), [Delimiter=",", Encoding=65001, QuoteStyle=QuoteStyle.Csv])'
    lines = [
        "let",
        f"    Source = {loader},",
    ]
    if effective_format != "parquet":
        lines.append(
            "    PromotedHeaders = Table.PromoteHeaders(Source, [PromoteAllScalars=true]),"
        )
        prev = "PromotedHeaders"
    else:
        prev = "Source"

    if table.source_columns:
        cols_literal = ", ".join(f'"{_escape_m_str(c)}"' for c in table.source_columns)
        lines.append(f"    SelectedColumns = Table.SelectColumns({prev}, {{{cols_literal}}}),")
        prev = "SelectedColumns"

    if effective_format != "parquet" and table.columns:
        seen_src: set[str] = set()
        type_pairs: list[str] = []
        allowed_src = set(table.source_columns) if table.source_columns else None
        for col in table.columns:
            src = col.source_column
            if allowed_src is not None and src not in allowed_src:
                continue
            if src in seen_src:
                continue
            seen_src.add(src)
            m_type = _TMDL_TO_M_TYPE.get(col.data_type, "type text")
            type_pairs.append(f'{{"{_escape_m_str(src)}", {m_type}}}')
        if type_pairs:
            pairs_str = ", ".join(type_pairs)
            lines.append(
                f'    TypedColumns = Table.TransformColumnTypes({prev}, {{{pairs_str}}}, "en-US"),'
            )
            prev = "TypedColumns"

    if table.table_kind == "dimension":
        lines.append(f"    DistinctRows = Table.Distinct({prev})")
        prev = "DistinctRows"
    else:
        lines[-1] = lines[-1].rstrip(",")

    lines.append("in")
    lines.append(f"    {prev}")
    return "\n".join(lines)
