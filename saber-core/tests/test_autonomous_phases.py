from __future__ import annotations

import json

import pytest

from saber.agent.agent_v2 import AutonomousRunner, RunConfig
from saber.agent.models_v2 import PHASE_ORDER, AutonomousPhase, SharedContext, TaskPriority
from saber.agent.workflow_engine import DynamicWorkflowEngine, ExecutionLimits
from saber.config import SaberConfig
from saber.tools.base import ExecResult


class FakeToolRegistry:
    def is_available(self, _tool: str) -> bool:
        return True

    def get(self, _tool: str):
        return None


class FakeExecutor:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def exec(self, command: str | list[str], timeout: int | None = None) -> ExecResult:
        if isinstance(command, list):
            tool = str(command[0]) if command else ""
            target = str(command[-1]) if command else ""
        else:
            parts = command.split()
            tool = parts[0] if parts else ""
            target = parts[-1] if parts else ""

        self.calls.append((tool, target))

        if tool == "subfinder":
            return ExecResult(exit_code=0, stdout="api.example.com\n", stderr="")

        if tool == "naabu":
            host = target or "example.com"
            return ExecResult(exit_code=0, stdout=f"{host}:443\n", stderr="")

        if tool == "httpx":
            if target.startswith("http"):
                url = target.rstrip("/")
            else:
                url = f"https://{target}"
            if "api" in url and "?" not in url:
                url = f"{url}/items?id=1"

            payload = {
                "url": url,
                "status_code": 200,
                "tech": ["React"],
                "content_type": "application/json" if "?" in url else "text/html",
            }
            return ExecResult(exit_code=0, stdout=json.dumps(payload) + "\n", stderr="")

        if tool == "katana":
            return ExecResult(exit_code=0, stdout="https://example.com/app?debug=1\n", stderr="")

        if tool == "nuclei":
            finding = {
                "template-id": "test-template",
                "matched-at": target,
                "info": {
                    "severity": "high",
                    "name": "Test finding",
                    "description": "Autonomous analyzer finding",
                },
            }
            return ExecResult(exit_code=0, stdout=json.dumps(finding) + "\n", stderr="")

        if tool == "ppmap":
            return ExecResult(exit_code=0, stdout="[VULNERABLE] prototype pollution\n", stderr="")

        return ExecResult(exit_code=0, stdout="", stderr="")

    async def exec_stream(self, command: str | list[str]):  # pragma: no cover
        _ = command
        if False:
            yield ""

    async def put_file(self, local_path: str, remote_path: str) -> None:  # pragma: no cover
        _ = (local_path, remote_path)

    async def get_file(self, remote_path: str, local_path: str) -> None:  # pragma: no cover
        _ = (remote_path, local_path)

    async def is_healthy(self) -> bool:  # pragma: no cover
        return True


@pytest.mark.asyncio
async def test_autonomous_phase_order_progression() -> None:
    engine = DynamicWorkflowEngine(
        config=object(),
        executor=FakeExecutor(),
        tool_registry=FakeToolRegistry(),
    )
    engine.limits = ExecutionLimits(max_tasks=200, max_depth=6, max_runtime=20)
    engine.concurrency_limit = 2

    ctx = await engine.run("example.com")

    assert [phase.value for phase in ctx.phase_history] == [phase.value for phase in PHASE_ORDER]
    assert ctx.phase_stats[AutonomousPhase.EXPLOIT].executed >= 1


@pytest.mark.asyncio
async def test_autonomous_stealth_auto_switches_on_exploit_phase() -> None:
    engine = DynamicWorkflowEngine(
        config=object(),
        executor=FakeExecutor(),
        tool_registry=FakeToolRegistry(),
    )
    engine.set_execution_mode("stealth", auto_switch_to_aggressive=True)
    engine.limits = ExecutionLimits(max_tasks=200, max_depth=6, max_runtime=20)
    engine.concurrency_limit = 2

    ctx = await engine.run("example.com")

    switches = [e for e in ctx.history if e.get("event") == "mode_switch"]
    assert switches
    assert switches[0]["from"] == "stealth"
    assert switches[0]["to"] == "aggressive"
    assert switches[0]["phase"] == "EXPLOIT"


@pytest.mark.asyncio
async def test_future_phase_tasks_are_deferred() -> None:
    engine = DynamicWorkflowEngine(
        config=object(),
        executor=FakeExecutor(),
        tool_registry=FakeToolRegistry(),
    )
    engine.context.mark_phase(AutonomousPhase.RECON)

    accepted = await engine.add_task(
        "future_analyze",
        "example.com",
        "nuclei",
        TaskPriority.HIGH,
        phase=AutonomousPhase.ANALYZE,
    )

    assert accepted is True
    assert engine.queue.empty()
    assert engine.context.phase_stats[AutonomousPhase.ANALYZE].deferred == 1

    engine.context.mark_phase(AutonomousPhase.ANALYZE)
    await engine._promote_deferred(AutonomousPhase.ANALYZE)
    assert engine.queue.qsize() == 1


def test_autonomous_report_includes_phase_metadata() -> None:
    runner = AutonomousRunner(RunConfig(target="example.com"))
    ctx = SharedContext(target="example.com")
    for phase in PHASE_ORDER:
        ctx.mark_phase(phase)
    ctx.phase_stats[AutonomousPhase.RECON].queued = 3
    ctx.phase_stats[AutonomousPhase.ANALYZE].executed = 2
    ctx.history.append(
        {
            "event": "phase_deep_think",
            "phase": "RECON",
            "summary": "Focus on subdomain intelligence and endpoint expansion.",
        }
    )
    ctx.history.append(
        {
            "event": "mode_switch",
            "from": "stealth",
            "to": "aggressive",
            "phase": "EXPLOIT",
            "reason": "phase_transition",
        }
    )

    runner._context = ctx
    report = runner._build_report(elapsed=1.7)

    assert report["phases"]["order"] == ["RECON", "ENUM", "ANALYZE", "EXPLOIT", "REPORT"]
    assert report["phases"]["history"] == [phase.value for phase in PHASE_ORDER]
    assert report["phases"]["stats"]["ANALYZE"]["executed"] == 2
    assert report["cognition"]["deep_thinking"][0]["phase"] == "RECON"
    assert report["meta"]["mode_effective"] == "aggressive"
    assert report["cognition"]["mode_switches"][0]["phase"] == "EXPLOIT"


def test_autonomous_runner_forces_container_executor() -> None:
    cfg = SaberConfig()
    cfg.executor.type = "host"

    runner = AutonomousRunner(RunConfig(target="example.com"), config=cfg)
    assert runner.config.executor.type == "container"


def test_autonomous_runner_invalid_mode_defaults_to_stealth() -> None:
    runner = AutonomousRunner(RunConfig(target="example.com", mode="invalid"))
    assert runner.run_config.mode == "stealth"
