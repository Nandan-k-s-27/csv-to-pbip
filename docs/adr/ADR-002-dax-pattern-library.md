# ADR-002: Template-Driven DAX Pattern Library

## Status
Accepted

## Context
Free-form LLM-generated DAX frequently introduces raw `/` division (causing divide-by-zero errors), hallucinated column names, or unbalanced delimiters.

## Decision
The `DaxAgent` selects from a curated library of parameterized DAX patterns (`src/csv_to_pbip/dax_patterns/library.py`) including base aggregations, time intelligence (`TOTALYTD`, `SAMEPERIODLASTYEAR`), `DIVIDE` ratios, `ALLSELECTED` shares, and domain SLA KPIs. Free-form DAX (`custom_dax`) is disabled unless `--allow-custom-dax` is explicitly passed, and all measures pass static linting.

## Consequences
- 100% of pattern-generated measures pass static syntax, `DIVIDE`, and reference-integrity checks.
- Adding new KPIs requires adding a tested template to `library.py`.
