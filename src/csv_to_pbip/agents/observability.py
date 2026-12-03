"""Structured JSON logging and optional OpenTelemetry hook for LLM calls."""

from __future__ import annotations

import json
import logging
import os
from contextlib import nullcontext
from typing import Any

logger = logging.getLogger("csv_to_pbip.llm")


def is_otel_enabled() -> bool:
    """Return True when CSV_TO_PBIP_OTEL_ENABLED is set to a truthy value."""
    return os.environ.get("CSV_TO_PBIP_OTEL_ENABLED", "").lower() in {"1", "true", "yes"}


def trace_llm_span(agent_name: str, prompt_version: str) -> Any:
    """Return an OpenTelemetry span context if enabled, else a no-op context."""
    if not is_otel_enabled():
        return nullcontext()
    from opentelemetry import trace

    tracer = trace.get_tracer("csv_to_pbip")
    return tracer.start_as_current_span(
        f"llm.{agent_name}",
        attributes={"agent.name": agent_name, "prompt.version": prompt_version},
    )


def log_llm_call(
    *,
    agent_name: str,
    prompt_version: str,
    prompt_hash: str,
    attempt: int,
    model: str,
    input_tokens: int,
    output_tokens: int,
    cost_usd: float,
    success: bool,
) -> None:
    """Emit a structured JSON log record for an LLM call (never logs secrets)."""
    record = {
        "event": "llm_call",
        "agent": agent_name,
        "prompt_version": prompt_version,
        "prompt_hash": prompt_hash,
        "attempt": attempt,
        "model": model,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cost_usd": cost_usd,
        "success": success,
    }
    logger.info(json.dumps(record))
