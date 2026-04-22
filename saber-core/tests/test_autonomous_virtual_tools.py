from __future__ import annotations

import json

import pytest

from saber.agent.models_v2 import AutonomousPhase, PentestTask, TaskPriority
from saber.agent.workflow_engine import DynamicWorkflowEngine
from saber.config import SaberConfig
from saber.tools.searxng import SearchResult, SearXNGClient
from saber.tools.toolkit import ToolRegistry


class DummyExecutor:
    async def exec(self, command, timeout=None):  # pragma: no cover
        _ = (command, timeout)
        raise AssertionError("DummyExecutor.exec should not be called for virtual tools")

    async def exec_stream(self, command):  # pragma: no cover
        _ = command
        if False:
            yield ""

    async def put_file(self, local_path, remote_path):  # pragma: no cover
        _ = (local_path, remote_path)

    async def get_file(self, remote_path, local_path):  # pragma: no cover
        _ = (remote_path, local_path)

    async def is_healthy(self):  # pragma: no cover
        return True


@pytest.mark.asyncio
async def test_virtual_caido_tool_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = SaberConfig()
    cfg.caido.enabled = True

    engine = DynamicWorkflowEngine(
        config=cfg,
        executor=DummyExecutor(),
        tool_registry=ToolRegistry(),
    )

    called: dict[str, object] = {}

    async def _fake_run_caido_tool(config, client, tool_name, params):
        called["config"] = config
        called["client"] = client
        called["tool_name"] = tool_name
        called["params"] = dict(params)
        return "[CAIDO] ok\n"

    monkeypatch.setattr("saber.agent.workflow_engine.run_caido_tool", _fake_run_caido_tool)

    task = PentestTask(
        priority=TaskPriority.MEDIUM,
        name="analyze_caido_requests",
        target="https://example.com",
        tool="caido_list_requests",
        context={"params": {"filter": 'req.host.eq:"example.com"', "limit": 20}},
        phase=AutonomousPhase.ANALYZE,
    )

    result = await engine._execute_virtual_tool(task)
    assert result.exit_code == 0
    assert called.get("tool_name") == "caido_list_requests"
    assert isinstance(called.get("params"), dict)
    assert called["params"].get("filter") == 'req.host.eq:"example.com"'


@pytest.mark.asyncio
async def test_virtual_searxng_results_promote_in_scope_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = SaberConfig()

    engine = DynamicWorkflowEngine(
        config=cfg,
        executor=DummyExecutor(),
        tool_registry=ToolRegistry(),
    )

    async def _fake_target_intel(self: SearXNGClient, domain: str):
        _ = domain
        return [
            SearchResult(
                title="API Docs",
                url="https://api.example.com/docs",
                content="",
                engine="duckduckgo",
            ),
            SearchResult(
                title="Out of scope",
                url="https://example.org/public",
                content="",
                engine="duckduckgo",
            ),
        ]

    monkeypatch.setattr(SearXNGClient, "search_target_intel", _fake_target_intel)

    task = PentestTask(
        priority=TaskPriority.LOW,
        name="recon_target_intel",
        target="example.com",
        tool="searxng_target_intel",
        context={"query": "example.com"},
        phase=AutonomousPhase.RECON,
    )

    result = await engine._execute_virtual_tool(task)
    payload = json.loads(result.stdout)
    assert payload["result_count"] == 2

    await engine._process_virtual_result(task, result)

    assert "https://api.example.com/docs" in engine.context.endpoints
    assert "https://example.org/public" not in engine.context.endpoints


@pytest.mark.asyncio
async def test_phase_deep_think_adds_history_event() -> None:
    cfg = SaberConfig()
    cfg.agent.deep_think_enabled = True

    engine = DynamicWorkflowEngine(
        config=cfg,
        executor=DummyExecutor(),
        tool_registry=ToolRegistry(),
    )

    class RouterStub:
        async def think(self, prompt, context):
            _ = (prompt, context)

            class Result:
                output = "Prioritize high-signal recon pivots and tighten endpoint validation."
                thinking = ""

            return Result()

    engine._router = RouterStub()  # type: ignore[assignment]

    await engine._run_phase_deep_think(AutonomousPhase.RECON, "example.com")

    events = [e for e in engine.context.history if e.get("event") == "phase_deep_think"]
    assert events
    assert events[0]["phase"] == "RECON"
