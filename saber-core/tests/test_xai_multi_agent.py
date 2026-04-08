"""xAI multi-agent uses Responses API per https://docs.x.ai/developers/model-capabilities/text/multi-agent.md"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from saber.ai.base import Message, Tool
from saber.ai.xai import XAIProvider, XAI_MULTI_AGENT_MODEL
from saber.config import XAIProviderConfig


@pytest.mark.asyncio
async def test_multi_agent_model_calls_responses_api(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_resp = MagicMock()
    mock_resp.output_text = "final answer"
    mock_resp.usage = MagicMock(total_tokens=123)

    mock_create = AsyncMock(return_value=mock_resp)
    client_instance = MagicMock()
    client_instance.responses.create = mock_create

    monkeypatch.setattr(
        "openai.AsyncOpenAI",
        lambda **kwargs: client_instance,
    )

    cfg = XAIProviderConfig(
        api_key="test-key",
        model=XAI_MULTI_AGENT_MODEL,
        multi_agent_effort="high",
        multi_agent_builtin_tools=["web_search", "x_search"],
    )
    prov = XAIProvider(cfg)
    r = await prov.generate(
        [Message(role="user", content="Summarize quantum computing")],
        tools=[Tool(name="run_cmd", description="x", parameters={})],
    )

    assert r.content == "final answer"
    assert r.tool_calls == []
    assert r.tokens_used == 123
    mock_create.assert_awaited_once()
    kw = mock_create.await_args.kwargs
    assert kw["model"] == XAI_MULTI_AGENT_MODEL
    assert kw["reasoning"] == {"effort": "high"}
    assert kw["input"] == [{"role": "user", "content": "Summarize quantum computing"}]
    assert kw["tools"] == [{"type": "web_search"}, {"type": "x_search"}]


@pytest.mark.asyncio
async def test_non_multi_agent_uses_chat_completions(monkeypatch: pytest.MonkeyPatch) -> None:
    class MockResponse:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "choices": [
                    {
                        "message": {"content": "hi", "tool_calls": []},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"total_tokens": 5},
            }

    class MockAsyncClient:
        async def __aenter__(self) -> MockAsyncClient:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def post(self, url: str, **kwargs: object) -> MockResponse:
            return MockResponse()

    monkeypatch.setattr(
        "saber.ai.xai.httpx.AsyncClient",
        lambda **kwargs: MockAsyncClient(),
    )

    cfg = XAIProviderConfig(api_key="k", model="grok-3")
    prov = XAIProvider(cfg)
    r = await prov.generate([Message(role="user", content="hi")])

    assert r.content == "hi"
    assert r.model == "grok-3"
