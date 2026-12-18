# Changelog

All notable changes to `csv-to-pbip` are documented in this file.

## [1.0.3] - 2026-12-19
- Added `opentelemetry` / `opentelemetry.*` to `[[tool.mypy.overrides]]` (`ignore_missing_imports = true`) so strict `mypy` passes in CI after `uv.lock` dropped the transitive `opentelemetry-api` package from the removed `anthropic` dependency.
- Hardened ingestion, DAX/TMDL/PBIR compilers, validators, and evals, and synced `uv.lock` with `pyproject.toml`.
- Normalized `ModelSpec` `Dim Date` and `_Measures` tables deterministically, kept `ModelSpec` descriptions concise to avoid LLM repetition truncation, backfilled missing relationship FK columns with endpoint validation in TMDL, and resolved `source_column` to TMDL display names in `DaxAgent` measures.

## [1.0.2] - 2026-12-14
- Cached the offline Microsoft JSON Schema registry (`@lru_cache`) in `json_schema.py` to avoid re-parsing schemas across validation runs.
- Deduplicated period-to-date DAX pattern generation (`mtd`, `qtd`, `ytd`) into `_time_intel_period_fn` and cleaned up `PERF` lints across `src/` and `evals/`.

## [1.0.1] - 2026-12-14
- Switched real LLM backend from Anthropic to Google Gemini (`GeminiClient` via `httpx`, `GEMINI_API_KEY`, `GEMINI_MODEL`, automatic `.env` loading, and HTTP/timeout retries).
- Added Power BI Desktop compatibility fixes: cleaned CSV export with `Csv.Document` + `Table.TransformColumnTypes`, TMDL `database`/`relationship` quoting, `date` -> `dateTime` normalization, single `isKey` + unique `source_column` validation, and case-sensitive PBIR `queryState` role normalization.
- Upgraded PBIR report styling (slate canvas, rounded white cards, drop shadows, padding, `AccessibleTheme.json` via `resourcePackages`) and anchored unfiltered YTD/MTD/QTD/YoY DAX measures to `_LatestDate`.
- Expanded `examples/sample.csv` to 100 rows and added the architecture diagram to `README.md`.

## [1.0.0] - 2026-12-04
- Complete end-to-end documentation, ADRs (`ADR-001` through `ADR-004`), `KNOWN_GAPS.md`, and `examples/sample.csv`.

## [0.9.0] - 2026-12-04
- Added 5-dataset evaluation suite (`evals/run_evals.py`) with hand-labeled column roles and real benchmark results.
- Added structured JSON LLM call logging and optional OpenTelemetry tracing hook (`CSV_TO_PBIP_OTEL_ENABLED`).

## [0.8.0] - 2026-12-04
- Added GitHub Actions CI (`ci.yml`), Windows PBIP validation (`validate-pbip-windows.yml`), release workflow (`release.yml`), PR template, `CONTRIBUTING.md`, and Fabric deployment `docs/runbook.md`.

## [0.7.0] - 2026-12-04
- Added unified validation gate (`json_schema`, `tmdl_check`, `integrity`, `dax_patterns_lint`, `layout_check`), orchestrator `pipeline.py`, Typer CLI (`generate`, `validate`, `profile`), and generated `examples/nyc-311` + `examples/nyc-tlc`.

## [0.6.0] - 2026-12-04
- Added `ReportAgent`, 12-column grid layout compiler, WCAG AA accessible theme, `pbir_writer.py`, and `pbip_writer.py`.

## [0.5.0] - 2026-12-04
- Added template-driven DAX pattern library (`dax_patterns/library.py`), `DaxAgent`, and static DAX linter.

## [0.4.0] - 2026-12-04
- Added `ModelAgent` (star schema + `Dim Date`), Power Query M generator (`SourcePath` parameter), Jinja2 TMDL compiler, and TMDL round-trip structural validator.

## [0.3.0] - 2026-12-04
- Added Pydantic specs (`AnalysisSpec`, `ModelSpec`, `MeasureSetSpec`, `ReportSpec`), `GeminiClient` + `MockClient`, `BaseAgent` retry loop, and `AnalysisAgent` with deterministic sanity layer.

## [0.2.0] - 2026-12-04
- Added deterministic CSV/TSV/Parquet loaders, PII detection & masking, dataset profiler (`ProfileSpec`), data cleaner, and NYC 311 / NYC TLC fetch scripts.

## [0.1.0] - 2026-12-04
- Initialized repository, vendored pinned Microsoft PBIR/PBIP JSON schemas (`schemas/VERSIONS.md`), architecture doc, and reference PBIP fixture.
