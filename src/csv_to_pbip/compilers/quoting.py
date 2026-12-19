"""Shared quoting, single-line sanitization, and safe path-segment helpers."""

from __future__ import annotations

import re

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UNSAFE_FILENAME_RE = re.compile(r'[<>:"/\\|?*]+')
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def quote_ident(name: str) -> str:
    """Quote a TMDL/DAX identifier in single quotes when it is not a simple identifier."""
    if not _SAFE_IDENT_RE.fullmatch(name):
        escaped = name.replace("'", "''")
        return f"'{escaped}'"
    return name


def escape_dax_bracket_name(name: str) -> str:
    """Escape closing brackets inside DAX column or measure references."""
    return name.replace("]", "]]")


def single_line(text: str) -> str:
    """Flatten newlines and trim whitespace to prevent line-oriented format injection."""
    return " ".join(text.splitlines()).strip()


def safe_filename(name: str, default: str = "table") -> str:
    """Sanitize a logical object name into a cross-platform filename stem."""
    cleaned = _UNSAFE_FILENAME_RE.sub("_", single_line(name)).strip(" .")
    if not cleaned or cleaned.upper() in _WINDOWS_RESERVED_NAMES:
        return default
    return cleaned


def is_safe_path_segment(value: str) -> bool:
    """Return True if value is a safe single directory/file name segment."""
    if not value or value in {".", ".."}:
        return False
    if value.endswith((".", " ")):
        return False
    if any(ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in value):
        return False
    return value.upper().split(".", 1)[0] not in _WINDOWS_RESERVED_NAMES
