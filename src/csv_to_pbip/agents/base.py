"""Base agent with prompt loading, Pydantic validation, and bounded repair loop."""

from __future__ import annotations

import logging
from pathlib import Path

from pydantic import BaseModel, ValidationError

from csv_to_pbip.agents.llm_client import LLMClient, LLMResponse
from csv_to_pbip.agents.observability import log_llm_call, trace_llm_span

logger = logging.getLogger(__name__)

PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"


class AgentRunResult[T: BaseModel](BaseModel):
    """Result of an agent execution including retries, tokens, and cost."""

    spec: T
    attempts: int
    total_input_tokens: int
    total_output_tokens: int
    total_cost_usd: float
    prompt_hashes: list[str]
    prompt_version: str


def extract_prompt_section(
    user_prompt: str, marker: str, next_markers: tuple[str, ...] = ()
) -> str:
    """Extract a JSON section following marker up to the first matching stop marker."""
    if marker not in user_prompt:
        return user_prompt.strip()
    raw = user_prompt.split(marker, 1)[1]
    for stop in (*next_markers, "\n\nPREVIOUS OUTPUT FAILED"):
        if stop in raw:
            raw = raw.split(stop, 1)[0]
    return raw.strip()


class BaseAgent[T: BaseModel]:
    """Base class for structured-output agents with max 3 validation retries."""

    agent_name: str = "base"
    prompt_file: str = ""
    prompt_version: str = "v1"
    response_model: type[T]

    def __init__(self, client: LLMClient, max_retries: int = 3) -> None:
        self.client = client
        self.max_retries = max_retries

    def load_system_prompt(self) -> str:
        """Load the versioned markdown system prompt."""
        path = PROMPTS_DIR / self.prompt_file
        return path.read_text(encoding="utf-8")

    def run_with_prompt(self, user_prompt: str) -> AgentRunResult[T]:
        """Execute prompt -> LLM -> Pydantic validation -> repair loop (max 3 retries)."""
        if self.max_retries < 0:
            raise ValueError(f"max_retries must be >= 0, got {self.max_retries}")
        system_prompt = self.load_system_prompt()
        current_prompt = user_prompt
        total_in = 0
        total_out = 0
        total_cost = 0.0
        hashes: list[str] = []
        last_error = ""

        for attempt in range(1, self.max_retries + 2):
            with trace_llm_span(self.agent_name, self.prompt_version):
                resp: LLMResponse = self.client.complete(
                    system_prompt=system_prompt,
                    user_prompt=current_prompt,
                    schema=self.response_model,
                    agent_name=self.agent_name,
                )
            total_in += resp.input_tokens
            total_out += resp.output_tokens
            total_cost += resp.cost_usd
            hashes.append(resp.prompt_hash)

            try:
                spec = self.response_model.model_validate_json(resp.content)
                log_llm_call(
                    agent_name=self.agent_name,
                    prompt_version=self.prompt_version,
                    prompt_hash=resp.prompt_hash,
                    attempt=attempt,
                    model=resp.model,
                    input_tokens=resp.input_tokens,
                    output_tokens=resp.output_tokens,
                    cost_usd=resp.cost_usd,
                    success=True,
                )
                return AgentRunResult(
                    spec=spec,
                    attempts=attempt,
                    total_input_tokens=total_in,
                    total_output_tokens=total_out,
                    total_cost_usd=round(total_cost, 6),
                    prompt_hashes=hashes,
                    prompt_version=self.prompt_version,
                )
            except ValidationError as exc:
                last_error = str(exc)
                log_llm_call(
                    agent_name=self.agent_name,
                    prompt_version=self.prompt_version,
                    prompt_hash=resp.prompt_hash,
                    attempt=attempt,
                    model=resp.model,
                    input_tokens=resp.input_tokens,
                    output_tokens=resp.output_tokens,
                    cost_usd=resp.cost_usd,
                    success=False,
                )
                logger.warning(
                    "Agent %s validation failed on attempt %d: %s",
                    self.agent_name,
                    attempt,
                    last_error,
                )
                current_prompt = (
                    f"{user_prompt}\n\n"
                    f"PREVIOUS OUTPUT FAILED VALIDATION (attempt {attempt}):\n"
                    f"{last_error}\n"
                    f"Fix all validation errors and emit a valid {self.response_model.__name__} JSON."
                )

        raise ValueError(
            f"Agent '{self.agent_name}' failed validation after {self.max_retries} retries: {last_error}"
        )
