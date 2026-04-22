"""SABER V2 Core Models — Task and SharedContext definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Optional


class TaskPriority(IntEnum):
    CRITICAL = 0   # Opportunistic Exploitation / Immediate Win
    HIGH = 1       # Active Analysis / Fuzzing / Heavy Recon
    MEDIUM = 2     # Standard scanning / Probing
    LOW = 3        # Passive Recon / Background tasks


class AutonomousPhase(str, Enum):
    RECON = "RECON"
    ENUM = "ENUM"
    ANALYZE = "ANALYZE"
    EXPLOIT = "EXPLOIT"
    REPORT = "REPORT"


PHASE_ORDER: tuple[AutonomousPhase, ...] = (
    AutonomousPhase.RECON,
    AutonomousPhase.ENUM,
    AutonomousPhase.ANALYZE,
    AutonomousPhase.EXPLOIT,
    AutonomousPhase.REPORT,
)


@dataclass(order=True)
class PentestTask:
    """Atomic unit of work in SABER V2."""
    priority: TaskPriority = field(compare=True)
    name: str = field(compare=False)
    target: str = field(compare=False)
    tool: str = field(compare=False)
    context: dict[str, Any] = field(default_factory=dict, compare=False)
    phase: AutonomousPhase = field(default=AutonomousPhase.RECON, compare=False)
    score: float = field(default=0.0, compare=True) # Used for secondary sorting in queue


@dataclass
class Finding:
    """A vulnerability or interesting discovery."""
    id: str
    title: str
    description: str
    severity: str # critical, high, medium, low, info
    tool: str
    target: str
    verified: bool = False
    evidence: str = ""
    remediation: str = ""
    parent_id: Optional[str] = None # To track attack chains
    attack_path: list[str] = field(default_factory=list)


@dataclass
class PhaseStats:
    queued: int = 0
    deferred: int = 0
    executed: int = 0
    skipped: int = 0
    findings: int = 0


@dataclass
class SharedContext:
    """Global state memory for the pentest session."""
    target: str
    endpoints: set[str] = field(default_factory=set)
    tech_stack: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    auth_tokens: dict[str, str] = field(default_factory=dict)
    waf_status: dict[str, dict[str, Any]] = field(default_factory=dict)
    history: list[dict[str, Any]] = field(default_factory=list)
    current_phase: AutonomousPhase = AutonomousPhase.RECON
    phase_history: list[AutonomousPhase] = field(default_factory=list)
    phase_stats: dict[AutonomousPhase, PhaseStats] = field(
        default_factory=lambda: {phase: PhaseStats() for phase in PHASE_ORDER}
    )

    def add_endpoint(self, url: str):
        self.endpoints.add(url)

    def mark_phase(self, phase: AutonomousPhase) -> None:
        self.current_phase = phase
        if not self.phase_history or self.phase_history[-1] != phase:
            self.phase_history.append(phase)

    def _stats(self, phase: AutonomousPhase) -> PhaseStats:
        if phase not in self.phase_stats:
            self.phase_stats[phase] = PhaseStats()
        return self.phase_stats[phase]

    def record_task_queued(self, phase: AutonomousPhase, *, deferred: bool = False) -> None:
        stats = self._stats(phase)
        stats.queued += 1
        if deferred:
            stats.deferred += 1

    def record_task_executed(self, phase: AutonomousPhase) -> None:
        self._stats(phase).executed += 1

    def record_task_skipped(self, phase: AutonomousPhase) -> None:
        self._stats(phase).skipped += 1

    def add_finding(self, finding: Finding, phase: AutonomousPhase | None = None):
        self.findings.append(finding)
        self._stats(phase or self.current_phase).findings += 1

    def get_attack_chain(self, finding_id: str) -> list[Finding]:
        """Traverse upwards to find the full path from recon to exploit."""
        chain = []
        curr = next((f for f in self.findings if f.id == finding_id), None)
        while curr:
            chain.insert(0, curr)
            if not curr.parent_id:
                break
            curr = next((f for f in self.findings if f.id == curr.parent_id), None)
        return chain
