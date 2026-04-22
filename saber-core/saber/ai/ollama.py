"""Ollama provider — local LLM with <think> block detection."""

from __future__ import annotations

import json
from typing import Any, AsyncIterator

import httpx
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
    parse_thinking_blocks,
    select_action_from_decide_response,
)
from saber.config import OllamaProviderConfig

logger = structlog.get_logger()


class OllamaProvider(AIProvider):
    name = "ollama"
    supports_thinking = True
    supports_tools = True
    supports_streaming = True

    def __init__(self, config: OllamaProviderConfig) -> None:
        self.config = config
        self._base_url = config.url.rstrip("/")

    def _api_url(self, path: str) -> str:
        return f"{self._base_url}{path}"

    async def _chat(
        self,
        messages: list[dict[str, str]],
        tools: list[dict] | None = None,
        stream: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "stream": stream,
            "options": {
                "num_ctx": self.config.num_ctx,
                "temperature": self.config.temperature,
            },
        }
        if tools:
            payload["tools"] = tools

        async with httpx.AsyncClient(timeout=600) as client:
            resp = await client.post(self._api_url("/api/chat"), json=payload)
            resp.raise_for_status()
            return resp.json()

    async def think(self, prompt: str, context: dict[str, Any]) -> ThinkingResult:
        formatted = format_thinking_prompt(prompt, context)
        messages = [{"role": "user", "content": formatted}]
        data = await self._chat(messages)

        content = data.get("message", {}).get("content", "")
        block = parse_thinking_blocks(content)

        return ThinkingResult(
            thinking=block.thinking,
            output=block.output,
            provider=self.name,
            model=self.config.model,
        )

    async def plan(self, objective: str, context: dict[str, Any]) -> PlanResult:
        prompt = format_plan_prompt(objective, context)
        result = await self.think(prompt, {})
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
        prompt = format_decide_prompt([o.model_dump() for o in options], context)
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
        api_messages = [{"role": m.role, "content": m.content} for m in messages]

        ollama_tools = None
        if tools:
            ollama_tools = [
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

        data = await self._chat(api_messages, tools=ollama_tools)
        msg = data.get("message", {})
        content = msg.get("content", "")
        block = parse_thinking_blocks(content)

        tool_calls: list[dict[str, Any]] = []
        for tc in msg.get("tool_calls", []):
            func = tc.get("function", {})
            tool_calls.append({
                "name": func.get("name", ""),
                "arguments": func.get("arguments", {}),
            })

        return AIResponse(
            content=block.output,
            thinking=block.thinking,
            tool_calls=tool_calls,
            provider=self.name,
            model=self.config.model,
        )

    async def stream(self, messages: list[Message]) -> AsyncIterator[str]:
        api_messages = [{"role": m.role, "content": m.content} for m in messages]
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": api_messages,
            "stream": True,
            "options": {
                "num_ctx": self.config.num_ctx,
                "temperature": self.config.temperature,
            },
        }

        async with httpx.AsyncClient(timeout=600) as client:
            async with client.stream(
                "POST", self._api_url("/api/chat"), json=payload
            ) as resp:
                async for line in resp.aiter_lines():
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        content = data.get("message", {}).get("content", "")
                        if content:
                            yield content
                    except json.JSONDecodeError:
                        continue

    async def health_check(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(self._api_url("/api/tags"))
                return resp.status_code == 200
        except Exception as exc:
            logger.warning("ollama_health_check_failed", error=str(exc))
            return False
