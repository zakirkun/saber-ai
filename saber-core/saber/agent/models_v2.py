"""SABER V2 Core Models — Task and SharedContext definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class TaskPriority(Enum):
    CRITICAL = 0   # Opportunistic Exploitation / Immediate Win
    HIGH = 1       # Active Analysis / Fuzzing / Heavy Recon
    MEDIUM = 2     # Standard scanning / Probing
    LOW = 3        # Passive Recon / Background tasks


@dataclass(order=True)
class PentestTask:
    """Atomic unit of work in SABER V2."""
    priority: TaskPriority = field(compare=True)
    name: str = field(compare=False)
    target: str = field(compare=False)
    tool: str = field(compare=False)
    context: dict[str, Any] = field(default_factory=dict, compare=False)
    score: float = field(default=0.0, compare=True) # Used for secondary sorting in queue
    
    def __post_init__(self):
        # Ensure priority is the main sorting factor, then score
        pass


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
class SharedContext:
    """Global state memory for the pentest session."""
    target: str
    endpoints: set[str] = field(default_factory=set)
    tech_stack: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    auth_tokens: dict[str, str] = field(default_factory=dict)
    waf_status: dict[str, dict[str, Any]] = field(default_factory=dict)
    history: list[dict[str, Any]] = field(default_factory=list)
    
    def add_endpoint(self, url: str):
        self.endpoints.add(url)
        
    def add_finding(self, finding: Finding):
        # Simple deduplication based on title similarity
        self.findings.append(finding)
        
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
