"""AIRouter — selects the best provider per task with fallback chain."""

from __future__ import annotations

from typing import Any

import structlog

from saber.ai.anthropic import AnthropicProvider
from saber.ai.base import AIProvider, AIResponse, Action, Message, PlanResult, TaskType, ThinkingResult, Tool
from saber.ai.gemini import GeminiProvider
from saber.ai.groq import GroqProvider
from saber.ai.ollama import OllamaProvider
from saber.ai.openai import OpenAIProvider
from saber.ai.xai import XAIProvider
from saber.config import SaberConfig

logger = structlog.get_logger()

_PROVIDER_MAP: dict[str, type] = {
    "anthropic": AnthropicProvider,
    "openai": OpenAIProvider,
    "ollama": OllamaProvider,
    "groq": GroqProvider,
    "gemini": GeminiProvider,
    "xai": XAIProvider,
}


class AIRouter:
    """Routes AI requests to the best available provider with automatic fallback."""

    def __init__(self, config: SaberConfig) -> None:
        self.config = config
        self._providers: dict[str, AIProvider] = {}
        self._init_providers()

    def _init_providers(self) -> None:
        providers_cfg = self.config.ai.providers
        mapping = {
            "anthropic": providers_cfg.anthropic,
            "openai": providers_cfg.openai,
            "ollama": providers_cfg.ollama,
            "groq": providers_cfg.groq,
            "gemini": providers_cfg.gemini,
            "xai": providers_cfg.xai,
        }
        for name, cfg in mapping.items():
            cls = _PROVIDER_MAP.get(name)
            if cls:
                self._providers[name] = cls(cfg)

    def get_provider(self, name: str) -> AIProvider | None:
        return self._providers.get(name)

    def _select_for_task(self, task_type: TaskType) -> list[str]:
        """Return ordered provider list for a given task type."""
        if task_type in (TaskType.THINK, TaskType.PLAN):
            thinking = self.config.ai.thinking_provider
            chain = [thinking] + [
                p for p in self.config.ai.fallback_chain if p != thinking
            ]
            return chain

        primary = self.config.ai.primary
        chain = [primary] + [
            p for p in self.config.ai.fallback_chain if p != primary
        ]
        return chain

    async def _try_providers(
        self, task_type: TaskType, fn_name: str, *args: Any, **kwargs: Any
    ) -> Any:
        chain = self._select_for_task(task_type)
        last_error: Exception | None = None

        for provider_name in chain:
            provider = self._providers.get(provider_name)
            if not provider:
                continue
            try:
                fn = getattr(provider, fn_name)
                result = await fn(*args, **kwargs)
                logger.info(
                    "ai_request_success",
                    provider=provider_name,
                    task=task_type.value,
                    fn=fn_name,
                )
                return result
            except Exception as exc:
                last_error = exc
                logger.warning(
                    "ai_provider_failed",
                    provider=provider_name,
                    task=task_type.value,
                    error=str(exc),
                )
                continue

        raise RuntimeError(
            f"All providers failed for {task_type.value}/{fn_name}: {last_error}"
        )

    async def think(self, prompt: str, context: dict[str, Any]) -> ThinkingResult:
        return await self._try_providers(TaskType.THINK, "think", prompt, context)

    async def plan(self, objective: str, context: dict[str, Any]) -> PlanResult:
        return await self._try_providers(TaskType.PLAN, "plan", objective, context)

    async def decide(self, options: list[Action], context: dict[str, Any]) -> Action:
        return await self._try_providers(TaskType.DECIDE, "decide", options, context)

    async def generate(
        self,
        messages: list[Message],
        tools: list[Tool] | None = None,
    ) -> AIResponse:
        return await self._try_providers(
            TaskType.GENERATE, "generate", messages, tools
        )

    async def stream(self, messages: list[Message]):
        """Stream from the primary provider (no fallback mid-stream)."""
        chain = self._select_for_task(TaskType.STREAM)
        for provider_name in chain:
            provider = self._providers.get(provider_name)
            if not provider:
                continue
            try:
                async for token in provider.stream(messages):
                    yield token
                return
            except Exception as exc:
                logger.warning(
                    "ai_stream_failed",
                    provider=provider_name,
                    error=str(exc),
                )
                continue
        raise RuntimeError("All providers failed for streaming")

    async def health_check_all(self) -> dict[str, bool]:
        results: dict[str, bool] = {}
        for name, provider in self._providers.items():
            results[name] = await provider.health_check()
        return results
