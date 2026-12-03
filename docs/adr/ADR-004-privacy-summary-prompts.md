# ADR-004: Privacy by Summary-Only & PII-Masked Prompts

## Status
Accepted

## Context
Enterprise datasets often contain sensitive records or PII that must never be sent in bulk to external LLM providers.

## Decision
Only deterministic statistical summaries (`ProfileSpec`) and an optional small row sample (default 5 rows) are passed to the LLM. Heuristic PII detection (`src/csv_to_pbip/ingest/pii.py`) masks flagged columns in sample rows and suppresses their `top_values`. A `--no-sample-rows` flag omits sample rows completely.

## Consequences
- Full datasets never leave the local machine.
- Users can run in strict metadata-only mode via `--no-sample-rows` or completely offline via `--mock`.
