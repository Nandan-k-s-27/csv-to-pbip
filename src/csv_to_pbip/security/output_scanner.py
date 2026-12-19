"""Independent post-LLM output security validator blocking PII, secrets, and cross-tenant leaks."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, Field

from csv_to_pbip.governance_fw.presidio_engine import PresidioEngine

SAFE_BLOCK_MESSAGE = (
    "Response blocked by output security validation. Sensitive or unauthorized content was "
    "detected and withheld; no sensitive details are disclosed."
)


class OutputScanResult(BaseModel):
    """Non-sensitive summary of output security validation (never stores matched values)."""

    passed: bool
    violation_rules: list[str] = Field(default_factory=list)
    violation_count: int = 0
    safe_message: str | None = None
    engine_used: str = "deterministic_builtin"


def _flatten_to_text(payload: Any) -> str:
    if isinstance(payload, BaseModel):
        return payload.model_dump_json()
    if isinstance(payload, str):
        return payload
    return json.dumps(payload, default=str)


def scan_output_payload(
    payload: Any,
    *,
    engine: PresidioEngine | None = None,
    forbidden_values: frozenset[str] = frozenset(),
    other_tenant_ids: frozenset[str] = frozenset(),
    block_pii: bool = True,
    block_secrets: bool = True,
) -> OutputScanResult:
    """Validate text, structured JSON, tables, or reports before delivery to the caller."""
    analyzer = engine or PresidioEngine()
    text = _flatten_to_text(payload)
    rules: set[str] = set()
    total_hits = 0

    detections = analyzer.analyze(text)
    for det in detections:
        is_secret = det.entity_type == "API_KEY_OR_SECRET"
        if (is_secret and block_secrets) or (not is_secret and block_pii):
            rules.add(f"entity:{det.entity_type}")
            total_hits += 1

    low_text = text.lower()
    for val in forbidden_values:
        if len(val) >= 5 and val.lower() in low_text:
            rules.add("blocked_value_leak")
            total_hits += 1

    for tenant_marker in other_tenant_ids:
        marker = tenant_marker.strip()
        if not marker:
            continue
        if len(marker) >= 4:
            matched = marker.lower() in low_text
        else:
            matched = bool(
                re.search(
                    rf"(?<![A-Za-z0-9]){re.escape(marker)}(?![A-Za-z0-9])", text, re.IGNORECASE
                )
            )
        if matched:
            rules.add("cross_tenant_leak")
            total_hits += 1

    passed = len(rules) == 0
    return OutputScanResult(
        passed=passed,
        violation_rules=sorted(rules),
        violation_count=total_hits,
        safe_message=None if passed else SAFE_BLOCK_MESSAGE,
        engine_used=analyzer.engine_name,
    )
