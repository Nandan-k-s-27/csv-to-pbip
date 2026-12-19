# ADR-004: Privacy by Default-Strict Metadata, DLP Firewall & Zero-Knowledge Governance

## Status
Accepted (Updated 2026-12-19)

## Context
Enterprise datasets often contain sensitive client records, PII, financial amounts, or confidential schema names that must never be leaked to external LLM providers.

## Decision
`csv-to-pbip` enforces four explicit governance modes (`--governance strict | zero_knowledge | airgap | standard`), defaulting to **`strict`**:

1. **Default `strict` mode**: Sends zero sample rows, zero `top_values`, zero exact value statistics (`min`/`max`/`mean`/quantiles), and redacted local paths (`<redacted>`) — only structural column metadata.
2. **`zero_knowledge` mode**: Adds reversible in-memory schema pseudonymization (`dataset_1`, `tbl_1`, `col_01`, ...) across all agent calls and retries, de-tokenizing back to real names locally before TMDL/PBIR compilation.
3. **`airgap` mode**: Hard-blocks non-`MockClient` LLM backends (`GovernanceViolationError`) for guaranteed zero network egress.
4. **Defense-in-depth outbound DLP firewall** (`src/csv_to_pbip/governance.py`, enforced in both `GovernedLLMClient` and `GeminiClient.complete`): Fail-closed scan of every outbound prompt for emails, phones (including Indian `+91` 5-5 format), SSNs, Indian PAN/Aadhaar, Luhn credit cards, IPv4, API keys/JWTs, local Windows/POSIX paths, and in-memory PII value fingerprints.
5. **Audit trail**: Writes `<out_dir>/governance_audit.json` on every run with SHA-256 payload hashes, byte counts, policy flags, and PII column names/reasons only (zero raw client data).

See [DATA_GOVERNANCE.md](../DATA_GOVERNANCE.md) for full details and residual risks.

## Consequences
- Full datasets and local file paths never leave the machine.
- Accidental PII or path regressions in prompts fail closed before HTTP transmission.
- Users can choose the exact privacy/intelligence tradeoff (`strict`, `zero_knowledge`, `airgap`, or opt-in `standard`).
