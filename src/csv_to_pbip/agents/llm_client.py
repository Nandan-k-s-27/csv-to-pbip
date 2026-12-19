"""LLM client interface with GeminiClient (real) and MockClient (offline/CI)."""

from __future__ import annotations

import hashlib
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

import httpx
from pydantic import BaseModel

from csv_to_pbip.governance import enforce_outbound_dlp

# Approximate pricing per 1M tokens (USD) for cost logging (paid tier; free tier is $0)
DEFAULT_INPUT_COST_PER_M = 0.15
DEFAULT_OUTPUT_COST_PER_M = 0.60
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


def compute_prompt_hash(system_prompt: str, user_prompt: str) -> str:
    """Compute a stable SHA-256 prefix for prompt caching and mock lookup."""
    payload = f"{system_prompt}\n---\n{user_prompt}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


class LLMResponse(BaseModel):
    """Structured response metadata and JSON payload from an LLM call."""

    content: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    model: str = "mock"
    prompt_hash: str
    cached: bool = False


class LLMClient(Protocol):
    """Protocol for LLM backends."""

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[BaseModel],
        agent_name: str = "agent",
    ) -> LLMResponse: ...


DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
TRANSIENT_HTTP_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
logger = logging.getLogger(__name__)


def _retry_delay_seconds(response: httpx.Response | None, attempt: int) -> float:
    """Compute retry backoff, honoring numeric Retry-After headers when present."""
    if response is not None:
        raw = response.headers.get("Retry-After", "")
        if isinstance(raw, str):
            cleaned = raw.strip()
            if cleaned.isdigit():
                return min(float(int(cleaned)), 30.0)
    return float(2**attempt)


def _extract_gemini_text(data: dict[str, Any]) -> str:
    """Extract the non-thought text payload from a Gemini generateContent response."""
    candidates = data.get("candidates", [])
    if not isinstance(candidates, list) or not candidates:
        block_reason = data.get("promptFeedback", {}).get("blockReason")
        if block_reason:
            logger.warning("Gemini returned no candidates (blockReason=%s)", block_reason)
        return ""
    first = candidates[0] if isinstance(candidates[0], dict) else {}
    finish_reason = first.get("finishReason")
    if finish_reason == "MAX_TOKENS":
        logger.warning("Gemini response truncated due to MAX_TOKENS")
    content = first.get("content", {})
    parts = content.get("parts", []) if isinstance(content, dict) else []
    if not isinstance(parts, list):
        return ""
    return "".join(
        str(part["text"])
        for part in parts
        if isinstance(part, dict) and not part.get("thought", False) and "text" in part
    )


class GeminiClient:
    """Real Google Gemini REST API client using structured JSON output at temperature=0."""

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        max_tokens: int = 16384,
        timeout: float = 120.0,
        max_http_retries: int = 3,
    ) -> None:
        resolved_key = (api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
        if not resolved_key:
            raise ValueError(
                "GEMINI_API_KEY is not set. Export it in your environment or pass --mock."
            )
        self._api_key = resolved_key
        raw_model = (model or os.environ.get("GEMINI_MODEL", "") or DEFAULT_GEMINI_MODEL).strip()
        self.model = raw_model.removeprefix("models/")
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.max_http_retries = max_http_retries

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[BaseModel],
        agent_name: str = "agent",
    ) -> LLMResponse:
        prompt_hash = compute_prompt_hash(system_prompt, user_prompt)
        enforce_outbound_dlp(
            system_prompt,
            user_prompt,
            agent_name=agent_name,
            check_paths=True,
        )
        url = f"{GEMINI_API_BASE}/{self.model}:generateContent"
        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.0,
                "maxOutputTokens": self.max_tokens,
                "responseMimeType": "application/json",
                "responseJsonSchema": schema.model_json_schema(),
            },
        }
        response: httpx.Response | None = None
        with httpx.Client(timeout=self.timeout) as http_client:
            for attempt in range(self.max_http_retries + 1):
                try:
                    response = http_client.post(
                        url,
                        headers={
                            "Content-Type": "application/json",
                            "x-goog-api-key": self._api_key,
                        },
                        json=payload,
                    )
                except httpx.TransportError:
                    if attempt < self.max_http_retries:
                        time.sleep(_retry_delay_seconds(None, attempt))
                        continue
                    raise
                if (
                    response.status_code in TRANSIENT_HTTP_STATUS_CODES
                    and attempt < self.max_http_retries
                ):
                    time.sleep(_retry_delay_seconds(response, attempt))
                    continue
                response.raise_for_status()
                break

        if response is None:
            raise RuntimeError("Gemini request loop exited without a response.")
        data: dict[str, Any] = response.json()
        raw_text = _extract_gemini_text(data)

        usage = data.get("usageMetadata", {})
        in_tok = int(usage.get("promptTokenCount", 0)) if isinstance(usage, dict) else 0
        out_tok = int(usage.get("candidatesTokenCount", 0)) if isinstance(usage, dict) else 0
        cost = round(
            (in_tok * DEFAULT_INPUT_COST_PER_M + out_tok * DEFAULT_OUTPUT_COST_PER_M) / 1_000_000,
            6,
        )
        return LLMResponse(
            content=raw_text or "{}",
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=cost,
            model=self.model,
            prompt_hash=prompt_hash,
            cached=False,
        )


MockHandler = Callable[[str, str, type[BaseModel]], str]


class MockClient:
    """Offline/CI mock LLM client backed by recorded JSON fixtures or deterministic handlers."""

    def __init__(
        self,
        fixtures_dir: Path | None = None,
        handlers: dict[str, MockHandler] | None = None,
    ) -> None:
        self.fixtures_dir = fixtures_dir
        self.handlers: dict[str, MockHandler] = handlers or {}

    def register_handler(self, agent_name: str, handler: MockHandler) -> None:
        """Register a deterministic fallback handler for an agent name."""
        self.handlers[agent_name] = handler

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[BaseModel],
        agent_name: str = "agent",
    ) -> LLMResponse:
        prompt_hash = compute_prompt_hash(system_prompt, user_prompt)
        if self.fixtures_dir is not None:
            fixture_path = self.fixtures_dir / f"{prompt_hash}.json"
            if fixture_path.is_file():
                return LLMResponse(
                    content=fixture_path.read_text(encoding="utf-8"),
                    input_tokens=0,
                    output_tokens=0,
                    cost_usd=0.0,
                    model="mock-fixture",
                    prompt_hash=prompt_hash,
                    cached=True,
                )

        if agent_name in self.handlers:
            content = self.handlers[agent_name](system_prompt, user_prompt, schema)
            return LLMResponse(
                content=content,
                input_tokens=0,
                output_tokens=0,
                cost_usd=0.0,
                model="mock-deterministic",
                prompt_hash=prompt_hash,
                cached=False,
            )

        raise KeyError(
            f"No mock fixture for hash={prompt_hash} and no handler registered for '{agent_name}'."
        )


def get_mock_client(client: Any) -> MockClient | None:
    """Return the underlying MockClient directly or through a GovernedLLMClient wrapper."""
    if isinstance(client, MockClient):
        return client
    inner = getattr(client, "inner", None)
    if isinstance(inner, MockClient):
        return inner
    return None
