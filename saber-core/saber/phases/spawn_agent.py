"""Phase 7: SPAWN SPECIALIST AGENT — delegate specific vulnerability class to sub-agent."""

from __future__ import annotations

from saber.phases.base import AgentContext, PhaseBase, PhaseResult


class SpawnAgentPhase(PhaseBase):
    name = "SPAWN"
    objectives = [
        "Identify vulnerability classes needing specialist attention",
        "Spawn dedicated sub-agents for each class",
        "Coordinate findings from specialists",
    ]
    entry_criteria = ["Potential vulnerabilities identified that need deeper testing"]
    exit_criteria = ["Specialist agents completed their analysis"]

    async def execute(self, context: AgentContext) -> PhaseResult:
        context.memory.add_context(
            "system",
            "Spawn phase: evaluating if specialist agents are needed.",
        )

        return PhaseResult(
            phase=self.name,
            success=True,
            summary="Specialist agent phase evaluated",
            data={},
        )
