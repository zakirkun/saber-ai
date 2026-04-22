from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest

from saber.ai.base import AIResponse, Action, Message, PlanResult, ThinkingResult
from saber.ai.router import AIRouter
from saber.config import SaberConfig


class FakeProvider:
    name = "fake"

    async def think(self, prompt: str, context: dict[str, Any]) -> ThinkingResult:
        _ = (prompt, context)
        return ThinkingResult(output="ok", provider=self.name, model="fake-1", tokens_used=7)

    async def plan(self, objective: str, context: dict[str, Any]) -> PlanResult:
        _ = (objective, context)
        return PlanResult(plan=[], provider=self.name, model="fake-1", tokens_used=9)

    async def decide(self, options: list[Action], context: dict[str, Any]) -> Action:
        _ = context
        chosen = options[0] if options else Action(name="noop")
        chosen.provider = self.name
        chosen.model = "fake-1"
        chosen.tokens_used = 5
        return chosen

    async def generate(
        self,
        messages: list[Message],
        tools: list[Any] | None = None,
    ) -> AIResponse:
        _ = (messages, tools)
        return AIResponse(content="ok", provider=self.name, model="fake-1", tokens_used=11)

    async def stream(self, messages: list[Message]) -> AsyncIterator[str]:
        _ = messages
        if False:
            yield ""

    async def health_check(self) -> bool:
        return True


@pytest.mark.asyncio
async def test_router_token_usage_aggregation() -> None:
    cfg = SaberConfig()
    cfg.ai.primary = "fake"
    cfg.ai.thinking_provider = "fake"
    cfg.ai.fallback_chain = ["fake"]

    router = AIRouter(cfg)
    router._providers = {"fake": FakeProvider()}  # type: ignore[assignment]

    await router.think("reason", {})
    await router.plan("plan", {})
    await router.decide([Action(name="opt1")], {})
    await router.generate([Message(role="user", content="hi")])

    usage = router.usage_snapshot()

    assert usage["calls"] == 4
    assert usage["total_tokens"] == 32
    assert usage["by_provider"]["fake"]["calls"] == 4
    assert usage["by_provider"]["fake"]["tokens"] == 32
    assert usage["by_task"]["think"]["tokens"] == 7
    assert usage["by_task"]["plan"]["tokens"] == 9
    assert usage["by_task"]["decide"]["tokens"] == 5
    assert usage["by_task"]["generate"]["tokens"] == 11
