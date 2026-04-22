"""Abstract base class for all AI providers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, AsyncIterator

from pydantic import BaseModel, Field


class TaskType(str, Enum):
    THINK = "think"
    PLAN = "plan"
    DECIDE = "decide"
    GENERATE = "generate"
    STREAM = "stream"


class Message(BaseModel):
    role: str = "user"
    content: str = ""
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    tool_results: list[dict[str, Any]] = Field(default_factory=list)


class Tool(BaseModel):
    name: str
    description: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)


class ThinkingResult(BaseModel):
    thinking: str = ""
    output: str = ""
    provider: str = ""
    model: str = ""
    tokens_used: int = 0


class PlanResult(BaseModel):
    thinking: str = ""
    plan: list[dict[str, Any]] = Field(default_factory=list)
    raw_output: str = ""
    provider: str = ""
    model: str = ""
    tokens_used: int = 0


class Action(BaseModel):
    name: str
    description: str = ""
    tool: str = ""
    args: dict[str, Any] = Field(default_factory=dict)
    confidence: float = 0.0
    provider: str = ""
    model: str = ""
    tokens_used: int = 0


class AIResponse(BaseModel):
    content: str = ""
    thinking: str = ""
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    provider: str = ""
    model: str = ""
    tokens_used: int = 0
    finish_reason: str = ""


class AIProvider(ABC):
    """Abstract base for all AI providers."""

    name: str = "base"
    supports_thinking: bool = False
    supports_tools: bool = False
    supports_streaming: bool = False

    @abstractmethod
    async def think(self, prompt: str, context: dict[str, Any]) -> ThinkingResult:
        """Extended thinking / deep reasoning."""
        ...

    @abstractmethod
    async def plan(self, objective: str, context: dict[str, Any]) -> PlanResult:
        """Generate an execution plan for the given objective."""
        ...

    @abstractmethod
    async def decide(
        self, options: list[Action], context: dict[str, Any]
    ) -> Action:
        """Pick the best action from a list of options."""
        ...

    @abstractmethod
    async def generate(
        self,
        messages: list[Message],
        tools: list[Tool] | None = None,
    ) -> AIResponse:
        """Generate a response, optionally with tool use."""
        ...

    @abstractmethod
    async def stream(self, messages: list[Message]) -> AsyncIterator[str]:
        """Stream a response token-by-token."""
        ...

    async def health_check(self) -> bool:
        """Return True if the provider is reachable."""
        try:
            result = await self.generate([Message(content="ping")])
            return bool(result.content)
        except Exception:
            return False
