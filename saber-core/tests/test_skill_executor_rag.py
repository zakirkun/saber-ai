from __future__ import annotations

import pytest

from saber.skills.executor import SkillExecutor
from saber.skills.loader import SkillDefinition, SkillStep
from saber.tools.base import ExecResult


class DummyExecutor:
    async def ensure_container(self) -> None:
        return None

    async def exec(self, command: str | list[str], timeout: int | None = None) -> ExecResult:
        _ = (command, timeout)
        return ExecResult(exit_code=0, stdout="", stderr="")


class MemoryStub:
    def __init__(self) -> None:
        self.calls: list[tuple[str, int]] = []

    async def recall(self, query: str, top_k: int = 5):
        self.calls.append((query, top_k))
        return [
            {
                "id": "f-001",
                "distance": 0.12,
                "text": "Prototype pollution found in /api/items?id=1",
                "metadata": {"type": "finding", "severity": "high"},
            }
        ]


@pytest.mark.asyncio
async def test_skill_executor_rag_query_action() -> None:
    skill = SkillDefinition(
        name="rag-recall-test",
        steps=[
            SkillStep(
                id="rag_1",
                action="rag_query",
                args="prototype pollution; top_k=3",
            )
        ],
    )
    memory = MemoryStub()
    executor = SkillExecutor(DummyExecutor(), memory_store=memory)

    result = await executor.execute(skill, variables={})

    assert result.success is True
    assert memory.calls == [("prototype pollution", 3)]
    assert "[RAG]" in result.combined_output
    assert "prototype pollution" in result.combined_output
