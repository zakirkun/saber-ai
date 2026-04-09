"""Dataclasses for agent loop results (mirrors airecon agent/models separation)."""

from __future__ import annotations

from dataclasses import dataclass, field

from saber.session import Finding


@dataclass
class IterationResult:
    iteration: int
    action: str = ""
    tool: str = ""
    output: str = ""
    findings: list[Finding] = field(default_factory=list)
    error: str = ""
    phase: str = ""
    fp_filtered: bool = False


@dataclass
class SessionResult:
    session_id: str
    iterations: int = 0
    findings: list[Finding] = field(default_factory=list)
    completed: bool = False
    error: str = ""
