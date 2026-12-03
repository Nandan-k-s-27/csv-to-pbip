# ADR-001: Spec -> Compiler -> Validator Architecture

## Status
Accepted

## Context
LLMs are prone to subtle syntax errors in indentation-sensitive TMDL files and verbose PBIR JSON schemas. Letting an LLM emit PBIP artifacts directly leads to broken projects and silent schema drift.

## Decision
LLMs only emit **Pydantic-validated JSON specifications** (`AnalysisSpec`, `ModelSpec`, `MeasureSetSpec`, `ReportSpec`). Deterministic Jinja2/Python compilers transform those specs into TMDL, Power Query M, PBIR JSON, and `.pbip` files. Dedicated validators check every output and feed errors back to the responsible agent (max 3 retries).

## Consequences
- 100% deterministic formatting and schema compliance for compiled outputs.
- Clear separation of concerns between semantic reasoning (LLM) and file generation (compiler).
