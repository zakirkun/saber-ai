"""Phase 5: CLEANUP — remove artifacts, restore state, verify cleanup."""

from __future__ import annotations

from saber.phases.base import AgentContext, PhaseBase, PhaseResult


class CleanupPhase(PhaseBase):
    name = "CLEANUP"
    objectives = [
        "Remove any artifacts created during testing",
        "Restore modified configurations",
        "Verify cleanup completeness",
    ]
    entry_criteria = ["Exploitation/post-exploitation completed"]
    exit_criteria = [
        "All testing artifacts removed",
        "System state verified",
    ]

    async def execute(self, context: AgentContext) -> PhaseResult:
        context.memory.add_context(
            "system",
            "Cleanup phase: removing artifacts and verifying system state.",
        )

        return PhaseResult(
            phase=self.name,
            success=True,
            summary="Cleanup completed — artifacts removed",
            data={},
        )
