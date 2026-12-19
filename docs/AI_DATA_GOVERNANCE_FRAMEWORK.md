# End-to-End AI Data Governance Framework

## Architecture

```text
CLIENT DATA SOURCES (CSV / TSV / Parquet — immutable local files)
  │
  ▼
FILE INGESTION LAYER (src/csv_to_pbip/ingestion/)
  • file_detector.py     — extension + PAR1 magic bytes + binary spoof + null-byte checks
  • file_integrity.py    — streaming SHA-256 hash, UUID dataset_id, immutable manifest
  • schema_validator.py  — duplicate/blank headers, malformed rows, formula/script scan
  • csv_loader.py / tsv_loader.py / parquet_loader.py — chunked/batched streaming + scan_complete flag
  │
  ▼
DATA PROFILING & VALIDATION (src/csv_to_pbip/profiling/)
  • profiler.py / data_quality.py — zero raw sensitive values, dup hashes, invalid formats, drift
  │
  ▼
CLASSIFICATION + PII DETECTION (src/csv_to_pbip/governance_fw/)
  • presidio_engine.py   — Microsoft Presidio adapter + deterministic Luhn/context fallback
  • pii_detector.py      — structured column-level PII inspection
  • classifier.py        — multi-signal classification (PUBLIC..HIGHLY_SENSITIVE + confidence + review flag)
  │
  ▼
ACCESS CONTROL & POLICY ENGINE (src/csv_to_pbip/governance_fw/)
  • rbac.py / abac.py / access_control.py — RBAC + ABAC (default deny)
  • policy_engine.py     — versioned YAML policies, wildcard block, NOT_FULLY_SCANNED block, fail-closed
  │
  ▼
MASKING & TOKENIZATION (src/csv_to_pbip/sanitization/)
  • masking.py           — full/partial mask, salted SHA-256 hash (pseudonymization, NOT anonymization)
  • tokenization.py      — tenant/column-scoped HMAC-SHA256 + isolated access-controlled TokenVault
  • sanitization_pipeline.py — drops BLOCK columns, transforms before AI access
  │
  ▼
SANITIZED DATA ACCESS LAYER (src/csv_to_pbip/data_access/)
  • tenant_isolation.py      — mandatory tenant row-level filtering
  • approved_data_service.py — schema/columns/sanitized rows/aggregations (no paths, no vault)
  • query_service.py         — DuckDB in-memory view, enable_external_access=false, row/byte limits
  │
  ▼
RUNTIME SECURITY & AI AGENT (src/csv_to_pbip/security/ & agent/)
  • input_validator.py / prompt_injection.py / tool_permissions.py
  • query_validator.py   — native DuckDB C++ SQL AST parser (`json_serialize_sql`)
  • agent_tools.py / secure_agent.py — `<UNTRUSTED_DATA>` quarantine, least-privilege tools
  • output_scanner.py    — blocks PII, secrets, raw value leaks, cross-tenant markers
  │
  ▼
TAMPER-EVIDENT AUDIT & CLI DASHBOARD (src/csv_to_pbip/audit/)
  • access_logger.py / violation_logger.py — SHA-256 hash-chained JSONL (zero raw PII/secrets)
  • audit_report.py      — real KPIs + chain verification (`csv-to-pbip audit`)
```

## Configuration

- [config/governance.yaml](../config/governance.yaml) — versioned policy rules, column overrides, classification defaults, RBAC roles/tools, ABAC constraints, and tenant overrides.
- [config/security.yaml](../config/security.yaml) — ingestion limits, Presidio config, SQL security limits, output scanning, audit retention, and provider privacy checklist.

## Installation & Execution

```bash
# Core install (Polars, PyArrow, DuckDB, Pydantic, PyYAML, Typer, httpx)
uv sync

# Optional: enable Microsoft Presidio NLP engine (not bundled offline)
uv pip install presidio-analyzer presidio-anonymizer
python -m spacy download en_core_web_lg

# Govern & inspect any CSV, TSV, or Parquet file (zero raw values exposed)
uv run csv-to-pbip govern path/to/file.csv --tenant tenant_a --user alice --role analyst --purpose analytics

# View real governance metrics & verify tamper-evident SHA-256 audit hash chain
uv run csv-to-pbip audit --format markdown
uv run csv-to-pbip audit --format json

# Generate a Power BI dashboard under default strict governance (or zero_knowledge / airgap)
uv run csv-to-pbip generate
uv run csv-to-pbip generate --governance zero_knowledge
uv run csv-to-pbip generate --governance airgap

# Run all unit, integration, golden, governance, and adversarial security tests
uv run pytest
uv run pytest tests/security
```

## Known Limitations & Honest Security Boundaries

- **Microsoft Presidio**: Optional runtime adapter is implemented (`PresidioEngine`), including custom recognizers for `INDIA_PAN`, `INDIA_AADHAAR`, and `API_KEY_OR_SECRET`. Presidio/spaCy are not installed in this environment, so runtime execution currently uses the deterministic built-in recognizer fallback (`engine_used: "deterministic_builtin"`).
- **No Web Frontend / Auth Server / Persistent Vault DB**: This project is a CLI/library (no FastAPI/web UI). `TokenVault` is in-memory and must be backed by KMS/HSM + encrypted persistent storage for multi-process production deployments.
- **Query Timeout**: DuckDB timeout checks run synchronously after execution; hard OS/process-level cancellation is not yet wired.
- **Compliance**: Designing with OWASP LLM Top 10, NIST Privacy Framework, and NIST AI RMF principles does not constitute formal regulatory compliance certification. Confirm your LLM vendor's zero-data-retention and training opt-out DPA terms before transmitting even metadata.
