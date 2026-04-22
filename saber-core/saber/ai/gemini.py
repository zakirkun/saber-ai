"""Google Gemini provider."""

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
    select_action_from_decide_response,
)
from saber.config import GeminiProviderConfig

logger = structlog.get_logger()

_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"


class GeminiProvider(AIProvider):
    name = "gemini"
    supports_thinking = False
    supports_tools = True
    supports_streaming = True

    def __init__(self, config: GeminiProviderConfig) -> None:
        self.config = config

    def _url(self, path: str) -> str:
        return f"{_BASE_URL}/models/{self.config.model}:{path}?key={self.config.api_key}"

    def _build_contents(self, messages: list[Message]) -> list[dict]:
        contents: list[dict] = []
        for m in messages:
            role = "user" if m.role == "user" else "model"
            contents.append({"role": role, "parts": [{"text": m.content}]})
        return contents

    async def _call(
        self, messages: list[Message], tools: list[Tool] | None = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"contents": self._build_contents(messages)}

        if tools:
            payload["tools"] = [
                {
                    "function_declarations": [
                        {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        }
                        for t in tools
                    ]
                }
            ]

        async with httpx.AsyncClient(timeout=120) as client:
            resp = await client.post(self._url("generateContent"), json=payload)
            resp.raise_for_status()
            return resp.json()

    async def think(self, prompt: str, context: dict[str, Any]) -> ThinkingResult:
        formatted = format_thinking_prompt(prompt, context)
        response = await self.generate([Message(content=formatted)])
        return ThinkingResult(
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
        data = await self._call(messages, tools)

        candidates = data.get("candidates", [])
        if not candidates:
            return AIResponse(provider=self.name, model=self.config.model)

        parts = candidates[0].get("content", {}).get("parts", [])
        content = ""
        tool_calls: list[dict[str, Any]] = []

        for part in parts:
            if "text" in part:
                content += part["text"]
            elif "functionCall" in part:
                fc = part["functionCall"]
                tool_calls.append({"name": fc["name"], "arguments": fc.get("args", {})})

        usage = data.get("usageMetadata", {})
        tokens = usage.get("totalTokenCount", 0)

        return AIResponse(
            content=content,
            tool_calls=tool_calls,
            provider=self.name,
            model=self.config.model,
            tokens_used=tokens,
        )

    async def stream(self, messages: list[Message]) -> AsyncIterator[str]:
        payload = {"contents": self._build_contents(messages)}

        async with httpx.AsyncClient(timeout=120) as client:
            async with client.stream(
                "POST", self._url("streamGenerateContent"), json=payload
            ) as resp:
                buffer = ""
                async for chunk in resp.aiter_text():
                    buffer += chunk
                    while "\n" in buffer:
                        line, buffer = buffer.split("\n", 1)
                        line = line.strip().rstrip(",")
                        if not line or line in ("[", "]"):
                            continue
                        try:
                            obj = json.loads(line)
                            for cand in obj.get("candidates", []):
                                for part in cand.get("content", {}).get("parts", []):
                                    if "text" in part:
                                        yield part["text"]
                        except json.JSONDecodeError:
                            continue

    async def health_check(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    f"{_BASE_URL}/models?key={self.config.api_key}"
                )
                return resp.status_code == 200
        except Exception as exc:
            logger.warning("gemini_health_check_failed", error=str(exc))
            return False
