"""PhaseBase — abstract base class for all pentest phases."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from saber.agent.memory import MemoryStore
from saber.ai.router import AIRouter
from saber.session import Session
from saber.tools.docker import DockerExecutor


@dataclass
class AgentContext:
    session: Session
    router: AIRouter
    memory: MemoryStore
    docker: DockerExecutor
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class PhaseResult:
    phase: str
    success: bool = True
    summary: str = ""
    findings_count: int = 0
    data: dict[str, Any] = field(default_factory=dict)


class PhaseBase(ABC):
    """Abstract base for all pentest phases."""

    name: str = ""
    objectives: list[str] = []
    entry_criteria: list[str] = []
    exit_criteria: list[str] = []

    @abstractmethod
    async def execute(self, context: AgentContext) -> PhaseResult:
        ...

    async def check_entry(self, context: AgentContext) -> bool:
        """Verify entry criteria are met before starting this phase."""
        return True

    async def check_completion(self, context: AgentContext) -> bool:
        """Check if phase objectives are met."""
        return True

    async def generate_summary(self, context: AgentContext) -> str:
        """Generate a summary of what was accomplished in this phase."""
        from saber.ai.base import Message

        response = await context.router.generate([Message(
            role="user",
            content=(
                f"Summarize the {self.name} phase results. "
                f"Objectives: {', '.join(self.objectives)}. "
                f"Target: {context.session.target}. "
                "Be concise."
            ),
        )])
        return response.content
