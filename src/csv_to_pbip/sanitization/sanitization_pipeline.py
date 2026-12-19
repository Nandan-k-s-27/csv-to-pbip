"""Policy-driven sanitization pipeline applied strictly BEFORE the AI agent receives data."""

from __future__ import annotations

import secrets

import polars as pl
from pydantic import BaseModel, Field

from csv_to_pbip.governance_fw.models import PolicyDecision
from csv_to_pbip.governance_fw.presidio_engine import PresidioEngine
from csv_to_pbip.sanitization.masking import full_mask, non_reversible_hash
from csv_to_pbip.sanitization.tokenization import TokenVault


class SanitizationSummary(BaseModel):
    """Non-sensitive accounting of transformations applied to a dataset."""

    records_processed: int
    records_excluded: int = 0
    columns_allowed: list[str] = Field(default_factory=list)
    columns_masked: list[str] = Field(default_factory=list)
    columns_tokenized: list[str] = Field(default_factory=list)
    columns_hashed: list[str] = Field(default_factory=list)
    columns_redacted: list[str] = Field(default_factory=list)
    columns_blocked: list[str] = Field(default_factory=list)
    masked_cells_count: int = 0


def apply_sanitization(
    df: pl.DataFrame,
    decision: PolicyDecision,
    *,
    tenant_id: str,
    vault: TokenVault | None = None,
    presidio: PresidioEngine | None = None,
    hash_salt: str | None = None,
) -> tuple[pl.DataFrame, SanitizationSummary]:
    """Produce a sanitized Polars DataFrame containing ONLY authorized transformed columns."""
    if not decision.allowed:
        empty = pl.DataFrame()
        return empty, SanitizationSummary(
            records_processed=0,
            records_excluded=df.height,
            columns_blocked=list(decision.blocked_columns),
        )

    token_vault = vault if vault is not None else TokenVault()
    salt = hash_salt if hash_salt is not None else secrets.token_hex(16)
    analyzer = presidio if presidio is not None else PresidioEngine()

    out_cols: dict[str, pl.Series] = {}
    masked_cells = 0

    for col in decision.approved_columns:
        if col in df.columns:
            out_cols[col] = df.get_column(col)

    for col in decision.masked_columns:
        if col in df.columns:
            vals = [full_mask(v) for v in df.get_column(col).to_list()]
            masked_cells += sum(1 for v in vals if v is not None)
            out_cols[col] = pl.Series(col, vals, dtype=pl.Utf8)

    for col in decision.redacted_columns:
        if col in df.columns:
            raw_vals = df.get_column(col).to_list()
            red_vals: list[str | None] = []
            for v in raw_vals:
                if v is None:
                    red_vals.append(None)
                else:
                    red_vals.append(
                        analyzer.anonymize(str(v), action="REDACT", column_context=col)
                    )
                    masked_cells += 1
            out_cols[col] = pl.Series(col, red_vals, dtype=pl.Utf8)

    for col in decision.hashed_columns:
        if col in df.columns:
            vals = [non_reversible_hash(v, salt=salt) for v in df.get_column(col).to_list()]
            masked_cells += sum(1 for v in vals if v is not None)
            out_cols[col] = pl.Series(col, vals, dtype=pl.Utf8)

    for col in decision.tokenized_columns:
        if col in df.columns:
            vals = [
                token_vault.tokenize(v, tenant_id=tenant_id, column_name=col)
                for v in df.get_column(col).to_list()
            ]
            masked_cells += sum(1 for v in vals if v is not None)
            out_cols[col] = pl.Series(col, vals, dtype=pl.Utf8)

    sanitized_df = pl.DataFrame(out_cols) if out_cols else pl.DataFrame()
    return sanitized_df, SanitizationSummary(
        records_processed=sanitized_df.height,
        columns_allowed=list(decision.approved_columns),
        columns_masked=list(decision.masked_columns),
        columns_tokenized=list(decision.tokenized_columns),
        columns_hashed=list(decision.hashed_columns),
        columns_redacted=list(decision.redacted_columns),
        columns_blocked=list(decision.blocked_columns),
        masked_cells_count=masked_cells,
    )
