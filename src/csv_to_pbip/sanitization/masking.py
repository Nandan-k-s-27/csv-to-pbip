"""Masking and non-reversible hashing helpers (hashing is pseudonymization, not anonymization)."""

from __future__ import annotations

import hashlib
import secrets


def full_mask(value: object | None) -> str | None:
    """Replace any non-null value completely with '[REDACTED]'."""
    if value is None:
        return None
    return "[REDACTED]"


def partial_mask(value: object | None, *, keep_last: int = 2) -> str | None:
    """Reveal only the trailing `keep_last` characters for longer strings; mask short ones fully."""
    if value is None:
        return None
    s = str(value)
    if len(s) <= keep_last + 2:
        return "****"
    return "*" * min(len(s) - keep_last, 8) + s[-keep_last:]


def non_reversible_hash(value: object | None, *, salt: str | None = None) -> str | None:
    """Compute a salted SHA-256 pseudonym digest.

    Note: Hashing is NOT equivalent to anonymization; low-entropy values remain vulnerable
    to dictionary attacks without a secret salt.
    """
    if value is None:
        return None
    effective_salt = salt if salt is not None else secrets.token_hex(16)
    digest = hashlib.sha256(f"{effective_salt}:{value}".encode()).hexdigest()[:16]
    return f"HASH_{digest}"
