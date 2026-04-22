"""xAI Grok provider — Chat Completions for standard models; Responses API for multi-agent."""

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
from saber.config import XAIProviderConfig

logger = structlog.get_logger()

_BASE_URL = "https://api.x.ai/v1"
# https://docs.x.ai/developers/model-capabilities/text/multi-agent.md
XAI_MULTI_AGENT_MODEL = "grok-4.20-multi-agent"


class XAIProvider(AIProvider):
    name = "xai"
    supports_thinking = False
    supports_tools = True
    supports_streaming = True

    def __init__(self, config: XAIProviderConfig) -> None:
        self.config = config
        self._openai_async: Any = None

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }

    def _uses_multi_agent_responses_api(self) -> bool:
        """Multi-agent Grok requires Responses API; Chat Completions is not supported."""
        m = (self.config.model or "").lower()
        return "multi-agent" in m

    def _async_openai(self) -> Any:
        if self._openai_async is None:
            from openai import AsyncOpenAI

            self._openai_async = AsyncOpenAI(
                api_key=self.config.api_key,
                base_url=_BASE_URL,
            )
        return self._openai_async

    @staticmethod
    def _messages_to_responses_input(messages: list[Message]) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        for m in messages:
            role = m.role if m.role in ("user", "assistant", "system", "developer") else "user"
            if not (m.content or "").strip() and not m.tool_results:
                continue
            out.append({"role": role, "content": m.content or ""})
        if not out:
            out.append({"role": "user", "content": ""})
        return out

    async def _responses_generate(
        self,
        messages: list[Message],
        *,
        log_tool_drop: bool,
    ) -> AIResponse:
        client = self._async_openai()
        input_items = self._messages_to_responses_input(messages)
        effort = (self.config.multi_agent_effort or "low").strip().lower()
        payload: dict[str, Any] = {
            "model": self.config.model,
            "input": input_items,
            "reasoning": {"effort": effort},
        }
        tools_cfg = self.config.multi_agent_builtin_tools
        if tools_cfg:
            payload["tools"] = [{"type": t} for t in tools_cfg]

        if log_tool_drop:
            logger.warning(
                "xai_multi_agent_ignores_function_tools",
                model=self.config.model,
                hint="Multi-agent models do not support client function tools; use multi_agent_builtin_tools",
            )

        resp = await client.responses.create(**payload)
        text = getattr(resp, "output_text", "") or ""
        tokens = 0
        if resp.usage is not None:
            tokens = getattr(resp.usage, "total_tokens", 0) or 0
        return AIResponse(
            content=text,
            tool_calls=[],
            provider=self.name,
            model=self.config.model,
            tokens_used=tokens,
            finish_reason="stop",
        )

    async def _chat(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        stream: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "stream": stream,
        }
        if tools:
            payload["tools"] = tools

        async with httpx.AsyncClient(timeout=120) as client:
            resp = await client.post(
                f"{_BASE_URL}/chat/completions",
                json=payload,
                headers=self._headers(),
            )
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
        if self._uses_multi_agent_responses_api():
            return await self._responses_generate(
                messages,
                log_tool_drop=bool(tools),
            )

        api_messages = [{"role": m.role, "content": m.content} for m in messages]

        api_tools = None
        if tools:
            api_tools = [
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

        data = await self._chat(api_messages, tools=api_tools)
        choice = data["choices"][0]
        msg = choice["message"]

        tool_calls: list[dict[str, Any]] = []
        for tc in msg.get("tool_calls", []):
            func = tc["function"]
            tool_calls.append({
                "name": func["name"],
                "arguments": json.loads(func["arguments"]) if isinstance(func["arguments"], str) else func["arguments"],
                "id": tc.get("id", ""),
            })

        usage = data.get("usage", {})
        return AIResponse(
            content=msg.get("content", "") or "",
            tool_calls=tool_calls,
            provider=self.name,
            model=self.config.model,
            tokens_used=usage.get("total_tokens", 0),
            finish_reason=choice.get("finish_reason", ""),
        )

    async def stream(self, messages: list[Message]) -> AsyncIterator[str]:
        if self._uses_multi_agent_responses_api():
            # Responses streaming differs from chat SSE; emit final text once.
            r = await self._responses_generate(messages, log_tool_drop=False)
            if r.content:
                yield r.content
            return

        api_messages = [{"role": m.role, "content": m.content} for m in messages]
        payload = {
            "model": self.config.model,
            "messages": api_messages,
            "stream": True,
        }

        async with httpx.AsyncClient(timeout=120) as client:
            async with client.stream(
                "POST",
                f"{_BASE_URL}/chat/completions",
                json=payload,
                headers=self._headers(),
            ) as resp:
                async for line in resp.aiter_lines():
                    if not line.startswith("data: "):
                        continue
                    data_str = line[6:]
                    if data_str.strip() == "[DONE]":
                        break
                    try:
                        obj = json.loads(data_str)
                        delta = obj["choices"][0].get("delta", {})
                        if "content" in delta and delta["content"]:
                            yield delta["content"]
                    except (json.JSONDecodeError, KeyError, IndexError):
                        continue

    async def health_check(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    f"{_BASE_URL}/models",
                    headers=self._headers(),
                )
                return resp.status_code == 200
        except Exception as exc:
            logger.warning("xai_health_check_failed", error=str(exc))
            return False
