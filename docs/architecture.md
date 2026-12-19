# Architecture

## Core Design Principle

**LLMs never write PBIR JSON or TMDL directly.**

```
CSV / Parquet
   │
   ▼
[Deterministic Ingest & Profiler] ──► profile.json (Pydantic) + cleaned data
   │                                   (PII masked; strict/zero_knowledge/airgap modes)
   ▼
[LLM Agent Pipeline] ──► Structured JSON Specs (Pydantic-validated)
   │                        ├─ AnalysisSpec
   │                        ├─ ModelSpec (star schema)
   │                        ├─ MeasureSetSpec (pattern-based DAX)
   │                        └─ ReportSpec (12-col grid layout)
   ▼
[Deterministic Compilers] ──► PBIP Project
   │                        ├─ *.pbip
   │                        ├─ *.SemanticModel/ (TMDL + M queries)
   │                        └─ *.Report/ (PBIR JSON + StaticResources theme)
   ▼
[Validators & Audit] ──► Schema, TMDL, integrity, DAX lint, layout, output DLP scan
   └─ On failure: retry responsible agent (max 3 retries); write governance_audit.json & run_manifest.json
```

## Power BI Project (PBIP) Format Status

Per Microsoft Learn:
- **PBIR (Power BI Enhanced Report format)** and **PBIP (Power BI Project)** are **Generally Available (GA)**, replacing the monolithic PBIR-Legacy `report.json` with a source-control-friendly folder of schema-validated JSON files.
- **TMDL (Tabular Model Definition Language)** is the indentation-sensitive, text-based semantic model format for PBIP (`*.SemanticModel/definition/`).

## PBIP Folder Structure

```text
<ProjectName>/
├── <ProjectName>.pbip
├── <ProjectName>.SemanticModel/
│   ├── definition.pbism
│   └── definition/
│       ├── database.tmdl
│       ├── model.tmdl
│       ├── expressions.tmdl
│       ├── relationships.tmdl
│       └── tables/
│           ├── Fact <Name>.tmdl
│           ├── Dim <Name>.tmdl
│           ├── Dim Date.tmdl
│           └── _Measures.tmdl
└── <ProjectName>.Report/
    ├── definition.pbir
    └── definition/
        ├── version.json
        ├── report.json
        └── pages/
            ├── pages.json
            └── <pageId>/
                ├── page.json
                └── visuals/
                    └── <visualId>/
                        └── visual.json
```

All JSON files in `*.pbip`, `definition.pbism`, `definition.pbir`, and `definition/` are validated against pinned schemas in `schemas/`.
