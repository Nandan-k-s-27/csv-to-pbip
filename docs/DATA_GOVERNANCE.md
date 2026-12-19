# Data Governance & AI Breach Protection

`csv-to-pbip` reads your source `.csv`, `.tsv`, or `.parquet` files (or star-schema directories) **100% locally** using Polars. Raw client datasets never leave your machine and Power BI Desktop loads directly from the local `SourcePath`.

## 4 Enforceable Governance Modes (`--governance`)

| Mode | Network LLM | Sample Rows | `top_values` | Value Stats (`min`/`max`/`mean`/quantiles) | Local File Paths | Real Table / Column Names | DLP Egress Firewall |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`strict` (default)** | Optional | **Blocked (0)** | **Blocked (0)** | **Blocked** | **Redacted** | Sent | **Fail-closed** |
| **`zero_knowledge`** | Optional | **Blocked (0)** | **Blocked (0)** | **Blocked** | **Redacted** | **Pseudonymized (`tbl_1`, `col_01`)** | **Fail-closed** |
| **`airgap`** | **Blocked** | **Blocked (0)** | **Blocked (0)** | **Blocked** | **Redacted** | Local only | **Fail-closed** |
| **`standard`** (opt-in) | Optional | Masked (if opted in) | Masked (non-PII only) | Non-PII only | **Redacted** | Sent | **Fail-closed** |

### Recommended Commands

```bash
# Default strict metadata-only mode (zero rows, values, stats, or paths leave the machine)
uv run csv-to-pbip generate "path/to/data" --out output

# Zero-knowledge mode (also replaces table/column/dataset names with opaque tokens)
uv run csv-to-pbip generate "path/to/data" --out output --governance zero_knowledge

# Air-gapped offline mode (zero network calls; mathematically blocks non-mock clients)
uv run csv-to-pbip generate "path/to/data" --out output --governance airgap

# Standalone governance scan & hash-chained audit report (configured via config/*.yaml)
uv run csv-to-pbip govern "path/to/data" --role analyst --purpose analytics
uv run csv-to-pbip audit --format markdown
```

## Defense-in-Depth Controls

1. **Local-Only Data Processing**: All CSV/TSV/Parquet loading, cleaning, profiling, relationship discovery, TMDL/PBIR compilation, and validation happen locally in Python/Polars. Generated `output/` artifacts are `.gitignore`d so client data is not accidentally committed.
2. **Expanded PII & Secret Detection** (`src/csv_to_pbip/ingest/pii.py`): Detects column names and value patterns for emails, international & Indian phone numbers, US SSNs, Indian PAN & Aadhaar numbers, Luhn-verified credit cards, IPv4 addresses, API keys/JWTs, person names (including `client_name`, `customer_name`, `patient_name`, `employee_name`, `beneficiary`, `nominee`), addresses, DOB/MRN, and bank/card fields.
3. **In-Memory PII Value Fingerprinting**: Distinct values (length >= 5) from flagged PII columns are tracked solely in memory during the run and never written to disk or logs.
4. **Fail-Closed Outbound DLP Egress Firewall** (`src/csv_to_pbip/governance.py` + `GeminiClient.complete`): Scans every outbound `system_prompt` and `user_prompt` (including all retry loops) before HTTP transmission for PII patterns, secrets, local Windows/POSIX paths, and in-memory PII value fingerprints. Violations raise `GovernanceViolationError` without transmitting bytes and without echoing raw matched values.
5. **Reversible Schema Pseudonymization** (`zero_knowledge` mode): Replaces dataset, table, and column names with opaque tokens (`dataset_1`, `tbl_1`, `col_01`, ...) in memory before calling the LLM, keeps retries pseudonymized, and de-tokenizes specs back to real Power BI names locally after validation.
6. **Non-Sensitive Governance Audit Log** (`governance_audit.json`): Written on every run with mode, policy flags, `sample_rows_sent`, `top_values_sent`, `value_stats_sent`, `source_paths_redacted`, `pii_columns_detected` (names + rule reasons only), `network_calls_made`, `network_calls_blocked`, per-call SHA-256 payload hashes, and byte counts.

## Residual Risks & Honest Boundaries

- In **`strict`** mode, column names and structural metadata (types, cardinality ratios, null percentages, pattern flags) are sent to the configured LLM API (`GEMINI_API_KEY`). Use **`zero_knowledge`** if column/table names themselves are confidential, or **`airgap`** if your compliance policy forbids any external API call.
- `governance_audit.json` protects against accidental leakage into LLM APIs and logs; it does not replace OS disk encryption, IAM/RBAC, or your enterprise LLM vendor's zero-data-retention DPA.
- For the full RBAC/ABAC, sanitization, AST SQL guard, prompt-injection scanner, and tamper-evident audit framework, see [AI Data Governance Framework](AI_DATA_GOVERNANCE_FRAMEWORK.md) (`config/governance.yaml`, `config/security.yaml`).
