# csv-to-pbip

An AI agent that takes a CSV, TSV, or Parquet dataset and compiles it into a **validated, Git-ready Power BI Project (PBIP)** containing a star-schema semantic model (**TMDL**), pattern-based **DAX** measures, and a designed **PBIR** report.

## Why `csv-to-pbip`?

LLMs should never write raw TMDL or PBIR JSON directly. `csv-to-pbip` enforces a strict **Spec -> Compiler -> Validator** architecture:

```mermaid
flowchart LR
    A["CSV / TSV / Parquet"] --> B["Deterministic Profiler & PII Masker"]
    B -->|"ProfileSpec (summary only)"| C["LLM Agents (Analysis, Model, DAX, Report)"]
    C -->|"Pydantic JSON Specs"| D["Deterministic Compilers (TMDL, M, PBIR, PBIP)"]
    D --> E["Validation Gate (Schema, TMDL, Integrity, DAX Lint, Layout)"]
    E -->|"Errors (max 3 retries)"| C
    E -->|"Pass"| F["Git-Ready PBIP + run_manifest.json"]
```

## Quickstart

```bash
uv sync
uv run csv-to-pbip generate examples/sample.csv --out output/sample --mock
```

To use the Gemini API (free tier available via Google AI Studio) instead of offline `--mock` mode:

```bash
export GEMINI_API_KEY="AIza..."   # PowerShell: $env:GEMINI_API_KEY="AIza..."
uv run csv-to-pbip generate examples/sample.csv --out output/sample
```

## CLI Usage

```bash
# Generate a PBIP project (offline mock mode, no sample rows sent)
uv run csv-to-pbip generate data.csv --out output/my_project --mock --no-sample-rows

# Validate an existing PBIP project against vendored Microsoft schemas & TMDL rules
uv run csv-to-pbip validate examples/nyc-311

# Deterministically profile a dataset without calling an LLM
uv run csv-to-pbip profile examples/sample.csv --out output/profile.json --no-sample-rows
```

## Evaluation Results (`--mock` Mode)

Results from `uv run python evals/run_evals.py` across 5 benchmark datasets (`evals/results/eval_report.json`):

| Dataset | Schema Valid | TMDL Valid | DAX Lint | Role Accuracy | Measures | Cost (USD) | Latency (ms) |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ecommerce_orders` | PASS | PASS | PASS | 71.4% | 9 | \$0.0000 | 381.8 |
| `nyc_311_sample` | PASS | PASS | PASS | 44.4% | 9 | \$0.0000 | 304.9 |
| `nyc_tlc_sample` | PASS | PASS | PASS | 55.6% | 12 | \$0.0000 | 353.1 |
| `saas_subscriptions` | PASS | PASS | PASS | 71.4% | 7 | \$0.0000 | 445.7 |
| `support_tickets` | PASS | PASS | PASS | 100.0% | 11 | \$0.0000 | 360.4 |

Aggregate metrics (`--mock`): **100.0%** schema validity, **100.0%** TMDL structural parse rate, **100.0%** DAX lint pass rate, **68.6%** average column-role accuracy vs. hand labels, **369.17 ms** average latency.

## Dataset Sources & Licenses

See [data/SOURCES.md](data/SOURCES.md) for full provenance, retrieval dates, and licenses:
- **NYC 311 Service Requests (`erm2-nwe9`)**: NYC Open Data Terms of Use
- **NYC TLC Yellow Taxi Trip Records (`2026-01`)**: NYC Open Data / NYC TLC Terms of Use
- **Synthetic Benchmarks** (`ecommerce_orders`, `saas_subscriptions`, `support_tickets`): MIT License

## Documentation

- [Architecture](docs/architecture.md)
- [Known Gaps & Limitations](docs/KNOWN_GAPS.md)
- [Fabric Deployment Runbook](docs/runbook.md)
- [Vendored Schema Versions](schemas/VERSIONS.md)
- [ADRs](docs/adr/ADR-001-spec-compiler-validator.md)

## Limitations

- Generated PBIPs are validated against pinned Microsoft JSON Schemas and structural TMDL checks; interactive Power BI Desktop opening and live Analysis Services DAX execution were not run in this environment (see [docs/KNOWN_GAPS.md](docs/KNOWN_GAPS.md)).

## Roadmap

- Live Gemini eval comparison vs. `--mock` baseline.
- Expanded Tabular Editor 2 BPA rule coverage in Windows CI.
- Multi-table / multi-CSV join discovery.

---

**Recommended GitHub Repository Description:**
`Compile CSV/Parquet datasets into validated, Git-ready Power BI Projects (PBIP) with TMDL star schemas, pattern-based DAX, and PBIR reports.`

**Recommended GitHub Topics:**
`power-bi`, `pbip`, `tmdl`, `pbir`, `dax`, `ai-agent`, `llm`, `data-profiling`, `ci-cd`, `fabric`
