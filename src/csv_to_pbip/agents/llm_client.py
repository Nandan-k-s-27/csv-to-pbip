"""LLM client interface with GeminiClient (real) and MockClient (offline/CI)."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

import httpx
from pydantic import BaseModel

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


class GeminiClient:
    """Real Google Gemini REST API client using structured JSON output at temperature=0."""

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        max_tokens: int = 4096,
        timeout: float = 120.0,
        max_http_retries: int = 3,
    ) -> None:
        resolved_key = api_key or os.environ.get("GEMINI_API_KEY", "")
        if not resolved_key:
            raise ValueError(
                "GEMINI_API_KEY is not set. Export it in your environment or pass --mock."
            )
        self._api_key = resolved_key
        self.model = model or os.environ.get("GEMINI_MODEL", "") or DEFAULT_GEMINI_MODEL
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
        for attempt in range(self.max_http_retries + 1):
            try:
                response = httpx.post(
                    url,
                    headers={
                        "Content-Type": "application/json",
                        "x-goog-api-key": self._api_key,
                    },
                    json=payload,
                    timeout=self.timeout,
                )
            except httpx.TransportError:
                if attempt < self.max_http_retries:
                    time.sleep(float(2**attempt))
                    continue
                raise
            if (
                response.status_code in TRANSIENT_HTTP_STATUS_CODES
                and attempt < self.max_http_retries
            ):
                time.sleep(float(2**attempt))
                continue
            response.raise_for_status()
            break

        assert response is not None
        data: dict[str, Any] = response.json()

        raw_text = ""
        candidates = data.get("candidates", [])
        if isinstance(candidates, list) and candidates:
            content = candidates[0].get("content", {})
            parts = content.get("parts", []) if isinstance(content, dict) else []
            if isinstance(parts, list) and parts:
                raw_text = str(parts[0].get("text", ""))

        # Validate/normalize JSON payload so downstream consumers always receive valid JSON text
        parsed = json.loads(raw_text) if raw_text else {}

        usage = data.get("usageMetadata", {})
        in_tok = int(usage.get("promptTokenCount", 0)) if isinstance(usage, dict) else 0
        out_tok = int(usage.get("candidatesTokenCount", 0)) if isinstance(usage, dict) else 0
        cost = round(
            (in_tok * DEFAULT_INPUT_COST_PER_M + out_tok * DEFAULT_OUTPUT_COST_PER_M) / 1_000_000,
            6,
        )
        return LLMResponse(
            content=json.dumps(parsed),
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
