"""Tamper-evident append-only hash-chained JSONL audit logger (zero raw PII/secrets)."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

GENESIS_HASH = "0" * 64


class AuditEvent(BaseModel):
    """Structured governance audit event with cryptographic hash chaining."""

    event_id: str = Field(default_factory=lambda: f"evt_{uuid.uuid4().hex[:16]}")
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    event_type: str = "data_access"
    severity: str = "INFO"
    user_id: str = ""
    tenant_id: str = ""
    agent_id: str | None = None
    session_id: str = ""
    dataset_id: str = ""
    source_file_hash: str = ""
    requested_columns: list[str] = Field(default_factory=list)
    approved_columns: list[str] = Field(default_factory=list)
    masked_columns: list[str] = Field(default_factory=list)
    tokenized_columns: list[str] = Field(default_factory=list)
    blocked_columns: list[str] = Field(default_factory=list)
    policy_version: str = ""
    authorization_decision: str = "DENY"
    processed_records: int = 0
    masked_records: int = 0
    blocked_records: int = 0
    transmitted_to_model: bool = False
    output_validation_result: str = "NOT_APPLICABLE"
    security_violation_type: str | None = None
    resolution_status: str = "recorded"
    prev_hash: str = GENESIS_HASH
    entry_hash: str = ""


def _compute_entry_hash(payload: dict[str, Any]) -> str:
    unsigned = {k: v for k, v in payload.items() if k != "entry_hash"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AccessLogger:
    """Append-only hash-chained JSONL writer supporting offline chain integrity verification."""

    def __init__(self, log_path: Path = Path("audit/governance_events.jsonl")) -> None:
        self.log_path = log_path
        self._lock = threading.Lock()
        self._last_hash = self._read_tail_hash()

    def _read_tail_hash(self) -> str:
        if not self.log_path.is_file():
            return GENESIS_HASH
        lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return GENESIS_HASH
        try:
            last: Any = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Audit log '{self.log_path}' has a corrupt tail entry; refusing to fork hash chain."
            ) from exc
        entry_hash = last.get("entry_hash") if isinstance(last, dict) else None
        if not isinstance(entry_hash, str):
            raise RuntimeError(
                f"Audit log '{self.log_path}' tail entry is missing 'entry_hash'; refusing to fork hash chain."
            )
        return entry_hash

    def log(self, event: AuditEvent) -> AuditEvent:
        """Seal event with prev_hash + entry_hash and append atomically to JSONL log."""
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            sealed_dict = event.model_dump()
            sealed_dict["prev_hash"] = self._last_hash
            sealed_dict["entry_hash"] = _compute_entry_hash(sealed_dict)
            sealed = AuditEvent.model_validate(sealed_dict)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(sealed.model_dump_json() + "\n")
            self._last_hash = sealed.entry_hash
            return sealed


def verify_audit_chain(log_path: Path) -> tuple[bool, int, str]:
    """Verify SHA-256 hash-chain integrity across every line of an audit JSONL file."""
    if not log_path.is_file():
        return True, 0, "No audit log file present."
    expected_prev = GENESIS_HASH
    count = 0
    for idx, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            data: dict[str, Any] = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, count, f"Corrupt JSON at line {idx}: {exc}"
        if data.get("prev_hash") != expected_prev:
            return False, count, f"Hash-chain break at line {idx} (prev_hash mismatch)."
        recomputed = _compute_entry_hash(data)
        if data.get("entry_hash") != recomputed:
            return False, count, f"Tampered entry detected at line {idx} (entry_hash mismatch)."
        expected_prev = recomputed
        count += 1
    return True, count, f"Audit chain verified ({count} entries)."
