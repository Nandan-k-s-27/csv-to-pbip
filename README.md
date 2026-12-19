# csv-to-pbip

An AI agent that takes a CSV, TSV, or Parquet dataset and compiles it into a **validated, Git-ready Power BI Project (PBIP)** containing a star-schema semantic model (**TMDL**), pattern-based **DAX** measures, and a designed **PBIR** report.

## Why `csv-to-pbip`?

LLMs should never write raw TMDL or PBIR JSON directly. `csv-to-pbip` enforces a strict **Spec -> Compiler -> Validator** architecture:

![csv-to-pbip Architecture](docs/images/architecture.jpg)

## Folder Structure

```text
csv-to-pbip/
├── input/
│   ├── source/        # Drop ONE single CSV, TSV, or Parquet file here
│   └── star_schema/   # Drop pre-modeled Fact + Dim CSV/TSV/Parquet files here (any count)
└── output/            # Single active Power BI PBIP output (replaced on every run)
```

All dataset files placed in `input/source/`, `input/star_schema/`, and generated artifacts in `output/` are `.gitignore`d so client data is never committed.

## Quickstart

```bash
uv sync
# Auto-detects input/star_schema/ (if populated) or input/source/, replaces output/,
# and enforces default strict data governance:
uv run csv-to-pbip generate

# Or pass an explicit file/folder offline with --mock:
uv run csv-to-pbip generate examples/sample.csv --out output --mock
```

To use the Gemini API (free tier available via Google AI Studio) instead of offline `--mock` mode:

```bash
export GEMINI_API_KEY="AIza..."   # PowerShell: $env:GEMINI_API_KEY="AIza..."
uv run csv-to-pbip generate
```

## CLI Usage

```bash
# Default strict metadata-only mode (0 sample rows, 0 top_values, 0 value stats, paths redacted)
uv run csv-to-pbip generate

# Zero-knowledge mode (also pseudonymizes table/column names before AI calls)
uv run csv-to-pbip generate --governance zero_knowledge

# Air-gapped offline mode (hard-blocks network LLM calls)
uv run csv-to-pbip generate --governance airgap

# Explicit path & output (new output replaces previous contents unless --no-replace is passed)
uv run csv-to-pbip generate data.csv --out output --mock

# Validate an existing PBIP project against vendored Microsoft schemas & TMDL rules
uv run csv-to-pbip validate examples/nyc-311

# Deterministically profile a dataset without calling an LLM
uv run csv-to-pbip profile examples/sample.csv --out output/profile.json

# Run the end-to-end zero-trust governance scan (ingestion, profiling, classification, policy)
uv run csv-to-pbip govern examples/sample.csv --role analyst --purpose analytics

# Verify SHA-256 hash-chain integrity and summarize governance audit metrics
uv run csv-to-pbip audit --format markdown
```

## Evaluation Results (`--mock` Mode)

Results from `uv run python evals/run_evals.py` across 5 benchmark datasets (`evals/results/eval_report.json`):

| Dataset | Schema Valid | TMDL Valid | DAX Lint | Role Accuracy | Measures | Cost (USD) | Latency (ms) |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ecommerce_orders` | PASS | PASS | PASS | 71.4% | 9 | \$0.0000 | 1892.7 |
| `nyc_311_sample` | PASS | PASS | PASS | 44.4% | 9 | \$0.0000 | 1615.5 |
| `nyc_tlc_sample` | PASS | PASS | PASS | 55.6% | 12 | \$0.0000 | 1784.6 |
| `saas_subscriptions` | PASS | PASS | PASS | 71.4% | 7 | \$0.0000 | 1858.6 |
| `support_tickets` | PASS | PASS | PASS | 100.0% | 11 | \$0.0000 | 1834.5 |

Aggregate metrics (`--mock`): **100.0%** schema validity, **100.0%** TMDL structural parse rate, **100.0%** DAX lint pass rate, **68.6%** average column-role accuracy vs. hand labels, **1797.17 ms** average latency.

## Dataset Sources & Licenses

See [data/SOURCES.md](data/SOURCES.md) for full provenance, retrieval dates, and licenses:
- **NYC 311 Service Requests (`erm2-nwe9`)**: NYC Open Data Terms of Use
- **NYC TLC Yellow Taxi Trip Records (`2026-01`)**: NYC Open Data / NYC TLC Terms of Use
- **Synthetic Benchmarks** (`ecommerce_orders`, `saas_subscriptions`, `support_tickets`): MIT License

## Documentation

- [Architecture](docs/architecture.md)
- [Data Governance & AI Breach Protection](docs/DATA_GOVERNANCE.md)
- [AI Data Governance Framework](docs/AI_DATA_GOVERNANCE_FRAMEWORK.md)
- [Governance & Security Policies](config/governance.yaml) (`config/security.yaml`)
- [Known Gaps & Limitations](docs/KNOWN_GAPS.md)
- [Fabric Deployment Runbook](docs/runbook.md)
- [Vendored Schema Versions](schemas/VERSIONS.md)
- [ADRs](docs/adr/ADR-001-spec-compiler-validator.md)

## Limitations

- Generated PBIPs are validated against pinned Microsoft JSON Schemas and structural TMDL checks; interactive Power BI Desktop opening and live Analysis Services DAX execution were not run in this environment (see [docs/KNOWN_GAPS.md](docs/KNOWN_GAPS.md)).

## Roadmap

- Live Gemini eval comparison vs. `--mock` baseline.
- Expanded Tabular Editor 2 BPA rule coverage in Windows CI.
- Snowflake (`Dim -> Dim`) and composite-key relationship discovery.

---

**Recommended GitHub Repository Description:**
`Compile CSV/Parquet datasets into validated, Git-ready Power BI Projects (PBIP) with TMDL star schemas, pattern-based DAX, and PBIR reports.`

**Recommended GitHub Topics:**
`power-bi`, `pbip`, `tmdl`, `pbir`, `dax`, `ai-agent`, `llm`, `data-profiling`, `ci-cd`, `fabric`
