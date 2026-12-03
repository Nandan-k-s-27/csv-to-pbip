"""LLM client interface with AnthropicClient (real) and MockClient (offline/CI)."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol, cast

import anthropic
from pydantic import BaseModel

# Approximate pricing per 1M tokens (USD) for cost logging
DEFAULT_INPUT_COST_PER_M = 3.0
DEFAULT_OUTPUT_COST_PER_M = 15.0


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


class AnthropicClient:
    """Real Anthropic SDK client using tool use for structured JSON output at temperature=0."""

    def __init__(
        self,
        model: str = "claude-sonnet-4-20250514",
        api_key: str | None = None,
        max_tokens: int = 4096,
    ) -> None:
        resolved_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        if not resolved_key:
            raise ValueError(
                "ANTHROPIC_API_KEY is not set. Export it in your environment or pass --mock."
            )
        self._client = anthropic.Anthropic(api_key=resolved_key)
        self.model = model
        self.max_tokens = max_tokens

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[BaseModel],
        agent_name: str = "agent",
    ) -> LLMResponse:
        prompt_hash = compute_prompt_hash(system_prompt, user_prompt)
        tool_name = f"emit_{schema.__name__}"
        tool_def: dict[str, Any] = {
            "name": tool_name,
            "description": f"Emit a valid {schema.__name__} JSON object.",
            "input_schema": schema.model_json_schema(),
        }
        messages_api = cast(Any, self._client.messages)
        msg = messages_api.create(
            model=self.model,
            max_tokens=self.max_tokens,
            temperature=0.0,
            system=system_prompt,
            messages=[{"role": "user", "content": user_prompt}],
            tools=[tool_def],
            tool_choice={"type": "tool", "name": tool_name},
        )
        tool_input: dict[str, Any] = {}
        for block in msg.content:
            if getattr(block, "type", None) == "tool_use":
                raw_input = getattr(block, "input", {})
                if isinstance(raw_input, dict):
                    tool_input = raw_input
                break

        in_tok = int(getattr(msg.usage, "input_tokens", 0))
        out_tok = int(getattr(msg.usage, "output_tokens", 0))
        cost = round(
            (in_tok * DEFAULT_INPUT_COST_PER_M + out_tok * DEFAULT_OUTPUT_COST_PER_M) / 1_000_000,
            6,
        )
        return LLMResponse(
            content=json.dumps(tool_input),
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
