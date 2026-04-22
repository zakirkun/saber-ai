"""Anthropic Claude provider — extended thinking, tool use, streaming."""

from __future__ import annotations

import json
from typing import Any, AsyncIterator

import structlog

from saber.ai.base import (
    AIProvider,
    AIResponse,
    Action,
    Message,
    PlanResult,
    ThinkingResult,
    Tool,
)
from saber.ai.thinking import (
    format_decide_prompt,
    format_plan_prompt,
    format_thinking_prompt,
    select_action_from_decide_response,
)
from saber.config import AnthropicProviderConfig

logger = structlog.get_logger()


class AnthropicProvider(AIProvider):
    name = "anthropic"
    supports_thinking = True
    supports_tools = True
    supports_streaming = True

    def __init__(self, config: AnthropicProviderConfig) -> None:
        self.config = config
        self._client: Any = None

    def _get_client(self) -> Any:
        if self._client is None:
            from anthropic import AsyncAnthropic

            self._client = AsyncAnthropic(api_key=self.config.api_key)
        return self._client

    async def think(self, prompt: str, context: dict[str, Any]) -> ThinkingResult:
        client = self._get_client()
        formatted = format_thinking_prompt(prompt, context)

        kwargs: dict[str, Any] = {
            "model": self.config.thinking_model,
            "max_tokens": self.config.max_tokens,
            "messages": [{"role": "user", "content": formatted}],
        }

        if self.config.extended_thinking:
            kwargs["thinking"] = {"type": "enabled", "budget_tokens": 10_000}

        response = await client.messages.create(**kwargs)

        thinking_text = ""
        output_text = ""
        for block in response.content:
            if block.type == "thinking":
                thinking_text += block.thinking
            elif block.type == "text":
                output_text += block.text

        return ThinkingResult(
            thinking=thinking_text,
            output=output_text,
            provider=self.name,
            model=self.config.thinking_model,
            tokens_used=response.usage.input_tokens + response.usage.output_tokens,
        )

    async def plan(self, objective: str, context: dict[str, Any]) -> PlanResult:
        result = await self.think(format_plan_prompt(objective, context), {})
        plan_data: list[dict[str, Any]] = []
        try:
            plan_data = json.loads(result.output)
        except (json.JSONDecodeError, TypeError):
            pass
        return PlanResult(
            thinking=result.thinking,
            plan=plan_data,
            raw_output=result.output,
            provider=self.name,
            model=result.model,
            tokens_used=result.tokens_used,
        )

    async def decide(self, options: list[Action], context: dict[str, Any]) -> Action:
        prompt = format_decide_prompt(
            [o.model_dump() for o in options], context
        )
        result = await self.think(prompt, {})
        chosen = select_action_from_decide_response(options, result.output)
        chosen.provider = self.name
        chosen.model = result.model
        chosen.tokens_used = result.tokens_used
        return chosen

    async def generate(
        self,
        messages: list[Message],
        tools: list[Tool] | None = None,
    ) -> AIResponse:
        client = self._get_client()

        api_messages = [{"role": m.role, "content": m.content} for m in messages]

        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "max_tokens": self.config.max_tokens,
            "messages": api_messages,
        }

        if tools:
            kwargs["tools"] = [
                {
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters,
                }
                for t in tools
            ]

        response = await client.messages.create(**kwargs)

        content_text = ""
        tool_calls: list[dict[str, Any]] = []
        for block in response.content:
            if block.type == "text":
                content_text += block.text
            elif block.type == "tool_use":
                tool_calls.append(
                    {"name": block.name, "arguments": block.input, "id": block.id}
                )

        return AIResponse(
            content=content_text,
            tool_calls=tool_calls,
            provider=self.name,
            model=self.config.model,
            tokens_used=response.usage.input_tokens + response.usage.output_tokens,
            finish_reason=response.stop_reason or "",
        )

    async def stream(self, messages: list[Message]) -> AsyncIterator[str]:
        client = self._get_client()
        api_messages = [{"role": m.role, "content": m.content} for m in messages]

        async with client.messages.stream(
            model=self.config.model,
            max_tokens=self.config.max_tokens,
            messages=api_messages,
        ) as stream:
            async for text in stream.text_stream:
                yield text

    async def health_check(self) -> bool:
        try:
            client = self._get_client()
            resp = await client.messages.create(
                model=self.config.model,
                max_tokens=32,
                messages=[{"role": "user", "content": "ping"}],
            )
            return bool(resp.content)
        except Exception as exc:
            logger.warning("anthropic_health_check_failed", error=str(exc))
            return False
