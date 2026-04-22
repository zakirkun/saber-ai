"""OpenAI provider — GPT-4o, o3 with tool use and streaming."""

from __future__ import annotations

import json
from typing import Any, AsyncIterator

import structlog

from saber.ai.base import (
    Action,
    AIProvider,
    AIResponse,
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

    @staticmethod
    def _messages_to_responses_input(messages: list[Message]) -> list[dict[str, str]]:
        input_items: list[dict[str, str]] = []
        for m in messages:
            role = m.role if m.role in ("user", "assistant", "system", "developer") else "user"
            if not (m.content or "").strip() and not m.tool_results:
                continue
            input_items.append({"role": role, "content": m.content or ""})

        if not input_items:
            input_items.append({"role": "user", "content": ""})
        return input_items

    @staticmethod
    def _tools_to_responses_tools(tools: list[Tool]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "name": t.name,
                "description": t.description,
                "parameters": t.parameters,
                # Responses function tools are strict by default. Keep prior non-strict behavior.
                "strict": False,
            }
            for t in tools
        ]

    @staticmethod
    def _item_get(item: Any, key: str, default: Any = None) -> Any:
        if isinstance(item, dict):
            return item.get(key, default)
        return getattr(item, key, default)

    def _parse_tool_calls(self, response: Any) -> list[dict[str, Any]]:
        tool_calls: list[dict[str, Any]] = []
        for item in getattr(response, "output", []) or []:
            if self._item_get(item, "type", "") != "function_call":
                continue

            raw_arguments = self._item_get(item, "arguments", "{}")
            arguments: dict[str, Any] = {}
            if isinstance(raw_arguments, str):
                try:
                    parsed_arguments = json.loads(raw_arguments)
                    if isinstance(parsed_arguments, dict):
                        arguments = parsed_arguments
                except json.JSONDecodeError:
                    arguments = {}
            elif isinstance(raw_arguments, dict):
                arguments = raw_arguments

            tool_calls.append(
                {
                    "name": self._item_get(item, "name", ""),
                    "arguments": arguments,
                    "id": self._item_get(item, "call_id", self._item_get(item, "id", ""))
                    or "",
                }
            )

        return tool_calls

    @staticmethod
    def _finish_reason_from_response(
        response: Any,
        tool_calls: list[dict[str, Any]],
    ) -> str:
        if tool_calls:
            return "tool_calls"

        status = getattr(response, "status", "") or ""
        if status == "completed":
            return "stop"

        if status == "incomplete":
            details = getattr(response, "incomplete_details", None)
            reason = getattr(details, "reason", "") if details is not None else ""
            if reason == "max_output_tokens":
                return "length"
            if reason:
                return reason
            return "incomplete"

        if (getattr(response, "output_text", "") or "") and not status:
            return "stop"

        return status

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

        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "max_output_tokens": self.config.max_tokens,
            "input": self._messages_to_responses_input(messages),
        }

        if tools:
            kwargs["tools"] = self._tools_to_responses_tools(tools)

        response = await client.responses.create(**kwargs)
        tool_calls = self._parse_tool_calls(response)

        usage = getattr(response, "usage", None)
        tokens_used = getattr(usage, "total_tokens", 0) if usage is not None else 0

        return AIResponse(
            content=getattr(response, "output_text", "") or "",
            tool_calls=tool_calls,
            provider=self.name,
            model=self.config.model,
            tokens_used=tokens_used,
            finish_reason=self._finish_reason_from_response(response, tool_calls),
        )

    async def stream(self, messages: list[Message]) -> AsyncIterator[str]:
        client = self._get_client()

        stream = await client.responses.create(
            model=self.config.model,
            max_output_tokens=self.config.max_tokens,
            input=self._messages_to_responses_input(messages),
            stream=True,
        )
        async for event in stream:
            if getattr(event, "type", "") != "response.output_text.delta":
                continue
            delta = getattr(event, "delta", "")
            if delta:
                yield delta

    async def health_check(self) -> bool:
        try:
            client = self._get_client()
            resp = await client.responses.create(
                model=self.config.model,
                max_output_tokens=16,
                input=[{"role": "user", "content": "ping"}],
            )
            return bool(getattr(resp, "id", None))
        except Exception as exc:
            logger.warning("openai_health_check_failed", error=str(exc))
            return False
