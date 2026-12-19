"""Row-level tenant isolation enforced strictly in the backend."""

from __future__ import annotations

import polars as pl


def enforce_tenant_row_filter(
    df: pl.DataFrame,
    *,
    dataset_tenant_id: str,
    principal_tenant_id: str,
    tenant_column: str | None = "tenant_id",
) -> pl.DataFrame:
    """Reject cross-tenant datasets and filter multi-tenant frames to `principal_tenant_id`."""
    if not principal_tenant_id:
        raise PermissionError("Missing principal tenant_id (default deny).")
    if dataset_tenant_id != principal_tenant_id:
        raise PermissionError("Cross-tenant dataset access denied.")
    if tenant_column and tenant_column in df.columns:
        return df.filter(pl.col(tenant_column).cast(pl.Utf8) == principal_tenant_id)
    return df
