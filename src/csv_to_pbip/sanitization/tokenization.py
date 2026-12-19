"""Keyed HMAC-SHA256 deterministic tokenization with an isolated, access-controlled TokenVault."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from csv_to_pbip.governance_fw.models import Principal


class VaultAccessDeniedError(PermissionError):
    """Raised when an unauthorized principal or AI agent attempts to access token mappings."""


class TokenVault:
    """Isolated cryptographic token store kept strictly separate from the AI agent.

    Uses keyed HMAC-SHA256 scoped by `(tenant_id, column_name)` so tokens are deterministic
    within a tenant/column for joins without enabling cross-tenant correlation.
    """

    def __init__(self, *, master_key: bytes | None = None) -> None:
        self._key = master_key if master_key is not None else secrets.token_bytes(32)
        self._mappings: dict[tuple[str, str], dict[str, str]] = {}

    def tokenize(self, value: object | None, *, tenant_id: str, column_name: str) -> str | None:
        """Return a keyed deterministic pseudonymous token for a non-null value."""
        if value is None:
            return None
        raw = str(value)
        msg = f"{tenant_id}\x1f{column_name}\x1f{raw}".encode()
        digest = hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:16]
        token = f"TOK_{digest}"
        bucket = self._mappings.setdefault((tenant_id, column_name), {})
        bucket[token] = raw
        return token

    def detokenize(
        self,
        token: str,
        *,
        principal: Principal,
        tenant_id: str,
        column_name: str,
    ) -> str | None:
        """Reverse a token ONLY for non-agent admin principals within the same tenant."""
        if principal.is_agent:
            raise VaultAccessDeniedError("AI agents are forbidden from accessing token mappings.")
        if principal.role != "admin":
            raise VaultAccessDeniedError(
                f"Role '{principal.role}' is not authorized to detokenize values."
            )
        if principal.tenant_id != tenant_id:
            raise VaultAccessDeniedError("Cross-tenant detokenization denied.")
        return self._mappings.get((tenant_id, column_name), {}).get(token)
