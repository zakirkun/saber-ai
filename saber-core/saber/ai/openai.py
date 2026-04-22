"""OpenAI provider — GPT-4o, o3 with tool use and streaming."""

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
from saber.config import OpenAIProviderConfig

logger = structlog.get_logger()


class OpenAIProvider(AIProvider):
    name = "openai"
    supports_thinking = False
    supports_tools = True
    supports_streaming = True

    def __init__(self, config: OpenAIProviderConfig) -> None:
        self.config = config
        self._client: Any = None

    def _get_client(self) -> Any:
        if self._client is None:
            from openai import AsyncOpenAI

            self._client = AsyncOpenAI(api_key=self.config.api_key)
        return self._client

    async def think(self, prompt: str, context: dict[str, Any]) -> ThinkingResult:
        formatted = format_thinking_prompt(prompt, context)
        response = await self.generate([Message(content=formatted)])
        return ThinkingResult(
            thinking="",
            output=response.content,
            provider=self.name,
            model=self.config.model,
            tokens_used=response.tokens_used,
        )

    async def plan(self, objective: str, context: dict[str, Any]) -> PlanResult:
        prompt = format_plan_prompt(objective, context)
        response = await self.generate([Message(content=prompt)])
        plan_data: list[dict[str, Any]] = []
        try:
            plan_data = json.loads(response.content)
        except (json.JSONDecodeError, TypeError):
            pass
        return PlanResult(
            thinking="",
            plan=plan_data,
            raw_output=response.content,
            provider=self.name,
            model=self.config.model,
            tokens_used=response.tokens_used,
        )

    async def decide(self, options: list[Action], context: dict[str, Any]) -> Action:
        prompt = format_decide_prompt([o.model_dump() for o in options], context)
        response = await self.generate([Message(content=prompt)])
        chosen = select_action_from_decide_response(options, response.content)
        chosen.provider = self.name
        chosen.model = self.config.model
        chosen.tokens_used = response.tokens_used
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
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in tools
            ]

        response = await client.chat.completions.create(**kwargs)
        choice = response.choices[0]

        tool_calls: list[dict[str, Any]] = []
        if choice.message.tool_calls:
            for tc in choice.message.tool_calls:
                tool_calls.append({
                    "name": tc.function.name,
                    "arguments": json.loads(tc.function.arguments),
                    "id": tc.id,
                })

        return AIResponse(
            content=choice.message.content or "",
            tool_calls=tool_calls,
            provider=self.name,
            model=self.config.model,
            tokens_used=response.usage.total_tokens if response.usage else 0,
            finish_reason=choice.finish_reason or "",
        )

    async def stream(self, messages: list[Message]) -> AsyncIterator[str]:
        client = self._get_client()
        api_messages = [{"role": m.role, "content": m.content} for m in messages]

        stream = await client.chat.completions.create(
            model=self.config.model,
            max_tokens=self.config.max_tokens,
            messages=api_messages,
            stream=True,
        )
        async for chunk in stream:
            if chunk.choices and chunk.choices[0].delta.content:
                yield chunk.choices[0].delta.content

    async def health_check(self) -> bool:
        try:
            client = self._get_client()
            resp = await client.chat.completions.create(
                model=self.config.model,
                max_tokens=16,
                messages=[{"role": "user", "content": "ping"}],
            )
            return bool(resp.choices)
        except Exception as exc:
            logger.warning("openai_health_check_failed", error=str(exc))
            return False
