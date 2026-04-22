from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from saber.ai.base import Message, Tool
from saber.ai.openai import OpenAIProvider
from saber.config import OpenAIProviderConfig


def _patch_async_openai(
    monkeypatch: pytest.MonkeyPatch,
    create_mock: AsyncMock,
) -> MagicMock:
    client_instance = MagicMock()
    client_instance.responses.create = create_mock
    monkeypatch.setattr("openai.AsyncOpenAI", lambda **kwargs: client_instance)
    return client_instance


@pytest.mark.asyncio
async def test_generate_uses_responses_api_and_maps_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_resp = MagicMock()
    mock_resp.output_text = "hello"
    mock_resp.output = []
    mock_resp.usage = MagicMock(total_tokens=42)
    mock_resp.status = "completed"
    mock_resp.incomplete_details = None

    mock_create = AsyncMock(return_value=mock_resp)
    _patch_async_openai(monkeypatch, mock_create)

    prov = OpenAIProvider(
        OpenAIProviderConfig(api_key="test-key", model="gpt-4o", max_tokens=1234)
    )
    response = await prov.generate(
        [
            Message(role="system", content="You are a helper"),
            Message(role="user", content="hello"),
        ],
        tools=[
            Tool(
                name="run_scan",
                description="Run network scan",
                parameters={
                    "type": "object",
                    "properties": {"target": {"type": "string"}},
                },
            )
        ],
    )

    assert response.content == "hello"
    assert response.tool_calls == []
    assert response.tokens_used == 42
    assert response.finish_reason == "stop"

    kw = mock_create.await_args.kwargs
    assert kw["model"] == "gpt-4o"
    assert kw["max_output_tokens"] == 1234
    assert kw["input"] == [
        {"role": "system", "content": "You are a helper"},
        {"role": "user", "content": "hello"},
    ]
    assert kw["tools"] == [
        {
            "type": "function",
            "name": "run_scan",
            "description": "Run network scan",
            "parameters": {
                "type": "object",
                "properties": {"target": {"type": "string"}},
            },
            "strict": False,
        }
    ]


@pytest.mark.asyncio
async def test_generate_parses_function_calls_and_sets_tool_finish_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_resp = MagicMock()
    mock_resp.output_text = ""
    mock_resp.output = [
        {
            "type": "function_call",
            "name": "run_scan",
            "arguments": '{"target":"example.com"}',
            "call_id": "call_1",
        },
        {
            "type": "function_call",
            "name": "save_result",
            "arguments": {"status": "ok"},
            "id": "item_2",
        },
        {"type": "message", "role": "assistant", "content": []},
    ]
    mock_resp.usage = None
    mock_resp.status = "completed"
    mock_resp.incomplete_details = None

    mock_create = AsyncMock(return_value=mock_resp)
    _patch_async_openai(monkeypatch, mock_create)

    prov = OpenAIProvider(OpenAIProviderConfig(api_key="test-key", model="gpt-4o"))
    response = await prov.generate([Message(role="user", content="scan example.com")])

    assert response.content == ""
    assert response.tokens_used == 0
    assert response.finish_reason == "tool_calls"
    assert response.tool_calls == [
        {
            "name": "run_scan",
            "arguments": {"target": "example.com"},
            "id": "call_1",
        },
        {
            "name": "save_result",
            "arguments": {"status": "ok"},
            "id": "item_2",
        },
    ]


@pytest.mark.asyncio
async def test_generate_maps_incomplete_max_output_tokens_to_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_resp = MagicMock()
    mock_resp.output_text = ""
    mock_resp.output = []
    mock_resp.usage = None
    mock_resp.status = "incomplete"
    mock_resp.incomplete_details = SimpleNamespace(reason="max_output_tokens")

    mock_create = AsyncMock(return_value=mock_resp)
    _patch_async_openai(monkeypatch, mock_create)

    prov = OpenAIProvider(OpenAIProviderConfig(api_key="test-key", model="gpt-4o"))
    response = await prov.generate([Message(role="user", content="hello")])

    assert response.finish_reason == "length"


@pytest.mark.asyncio
async def test_stream_emits_output_text_deltas(monkeypatch: pytest.MonkeyPatch) -> None:
    events = [
        SimpleNamespace(type="response.created"),
        SimpleNamespace(type="response.output_text.delta", delta="Hel"),
        SimpleNamespace(type="response.output_text.delta", delta="lo"),
        SimpleNamespace(type="response.completed"),
    ]

    async def event_stream():
        for event in events:
            yield event

    mock_create = AsyncMock(return_value=event_stream())
    _patch_async_openai(monkeypatch, mock_create)

    prov = OpenAIProvider(OpenAIProviderConfig(api_key="test-key", model="gpt-4o"))
    chunks = [chunk async for chunk in prov.stream([Message(role="user", content="hello")])]

    assert "".join(chunks) == "Hello"

    kw = mock_create.await_args.kwargs
    assert kw["model"] == "gpt-4o"
    assert kw["stream"] is True
    assert kw["max_output_tokens"] == 16_000
    assert kw["input"] == [{"role": "user", "content": "hello"}]


@pytest.mark.asyncio
async def test_health_check_uses_responses_api(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_create = AsyncMock(return_value=SimpleNamespace(id="resp_123"))
    _patch_async_openai(monkeypatch, mock_create)

    prov = OpenAIProvider(OpenAIProviderConfig(api_key="test-key", model="gpt-4o"))
    assert await prov.health_check() is True

    kw = mock_create.await_args.kwargs
    assert kw == {
        "model": "gpt-4o",
        "max_output_tokens": 16,
        "input": [{"role": "user", "content": "ping"}],
    }


@pytest.mark.asyncio
async def test_health_check_returns_false_on_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_create = AsyncMock(side_effect=RuntimeError("boom"))
    _patch_async_openai(monkeypatch, mock_create)

    prov = OpenAIProvider(OpenAIProviderConfig(api_key="test-key", model="gpt-4o"))
    assert await prov.health_check() is False
