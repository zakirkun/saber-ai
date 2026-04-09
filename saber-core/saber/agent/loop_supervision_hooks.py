"""Watchdog / reflector hooks before tool execution (airecon: loop_supervision)."""

from __future__ import annotations

from saber.agent.decision import Decision
from saber.tools.caido_dispatch import is_caido_tool


class _LoopSupervisionHooksMixin:
    """Applies SupervisionLayer when the model returns no concrete tool/command."""

    def _apply_decision_supervision(self, decision: Decision) -> None:
        if (
            not decision.command
            and not (decision.tool and is_caido_tool(decision.tool))
            and decision.action_type != "skill"
        ):
            self.supervision.record_no_tool()
            if self.supervision.needs_watchdog():
                extracted = self.supervision.build_watchdog_command(decision.reasoning)
                if extracted:
                    self._emit(f"[WATCHDOG] Auto-executing: {extracted[:100]}")
                    decision.command = extracted
                    decision.action_type = "command"
            elif self.supervision.needs_reflector():
                msg = self.supervision.build_reflector_message(
                    self.supervision.state.no_tool_iterations,
                    self.session.current_phase.value,
                )
                self._emit(msg)
        else:
            self.supervision.record_tool_call()
