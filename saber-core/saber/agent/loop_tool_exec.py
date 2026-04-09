"""Sandbox / Docker / Caido execution and replanning (airecon: executors slice)."""

from __future__ import annotations

import asyncio
from typing import Any

import structlog

from saber.agent.decision import Decision
from saber.tools.caido_dispatch import is_caido_tool, run_caido_tool
from saber.tools.caido_graphql import CaidoGraphQLClient
from saber.tools.guard import GuardError

logger = structlog.get_logger()


class _LoopToolExecMixin:
    async def _try_replan(self, failed_step: Any, objective: str) -> None:
        if self._replan_count >= self.MAX_REPLAN_ATTEMPTS:
            self._emit(f"[REPLAN] Max replan attempts ({self.MAX_REPLAN_ATTEMPTS}) reached, continuing.")
            return
        if not self._plan:
            return

        self._emit(f"[REPLAN] Step failed: {failed_step.description[:100]}. Replanning...")
        try:
            new_plan = await self.planner.replan(
                failed_step, self._plan,
                context={
                    "target": self.session.target,
                    "mode": self.session.mode,
                    "phase": self.session.current_phase.value,
                },
            )
            self._plan = new_plan
            self._replan_count += 1
            self._emit(f"[REPLAN] New plan (rev {new_plan.revision}): {len(new_plan.steps)} steps")
        except Exception as exc:
            logger.warning("replan_failed", error=str(exc))
            self._emit(f"[REPLAN] Failed: {exc}")

    async def _execute_skill(self, decision: Decision) -> str:
        assert decision.skill is not None
        if not self._check_scope(str(decision.args.get("target", self.session.target))):
            return "[BLOCKED] Target out of scope"
        variables = {k: str(v) for k, v in decision.args.items()}
        skill_result = await self.skill_executor.execute(
            decision.skill, variables, self.tool_registry,
        )
        return skill_result.combined_output

    async def _execute_command(self, decision: Decision) -> str:
        target = decision.args.get("target", self.session.target)
        if not self._check_scope(str(target)):
            return "[BLOCKED] Target out of scope"

        if is_caido_tool(decision.tool):
            if self._caido is None:
                self._caido = CaidoGraphQLClient(self.config)
            return await run_caido_tool(
                self.config,
                self._caido,
                decision.tool,
                dict(decision.args),
            )

        if not (decision.command or "").strip():
            # If it's ppmap, the command might be empty but the tool is set
            if decision.tool == "ppmap":
                return await self.ppmap.run(target)
            return "No command to run"

        # Apply Security Guardlines
        try:
            # Special handling for ppmap wrapper
            if decision.tool == "ppmap" or (decision.command and decision.command.startswith("ppmap ")):
                 return await self.ppmap.run(target)

            self.guard.validate(decision.command)
        except GuardError as exc:
            self._emit(f"[GUARDLINE] Blocked: {exc.reason} - {exc.message}")
            return f"[BLOCKED] Security violation: {exc.message}"

        for attempt in range(self.MAX_RETRIES):
            exec_result = await self.executor.exec(decision.command)
            if exec_result.timed_out:
                logger.warning("command_timeout", command=decision.command[:100], attempt=attempt)
                continue
            if exec_result.exit_code == 0 or exec_result.stdout:
                return exec_result.stdout or exec_result.stderr
            if attempt < self.MAX_RETRIES - 1:
                logger.warning(
                    "command_retry",
                    command=decision.command[:100],
                    exit_code=exec_result.exit_code,
                    attempt=attempt,
                )
                await asyncio.sleep(2 ** attempt)

        return f"Command failed after {self.MAX_RETRIES} attempts: {exec_result.stderr}"

    def _check_scope(self, target: str) -> bool:
        return self.session_mgr.is_in_scope(self.session, target)
