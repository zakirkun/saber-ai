"""TaskPlanner — thinking + planning loop with dynamic re-planning."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import structlog

from saber.ai.base import Message
from saber.ai.router import AIRouter
from saber.config import SaberConfig
from saber.knowledge.store import KnowledgeStore
from saber.prompts.catalog import build_prompt_messages

logger = structlog.get_logger()


@dataclass
class PlanStep:
    id: int
    phase: str
    skill: str = ""
    tool: str = ""
    args: str = ""
    description: str = ""
    expected_output: str = ""
    success_criteria: str = ""
    status: str = "pending"
    result: str = ""


@dataclass
class ExecutionPlan:
    objective: str
    steps: list[PlanStep] = field(default_factory=list)
    current_step: int = 0
    completed: bool = False
    revision: int = 0

    @property
    def next_step(self) -> PlanStep | None:
        for s in self.steps:
            if s.status == "pending":
                return s
        return None

    def mark_step_done(self, step_id: int, result: str = "") -> None:
        for s in self.steps:
            if s.id == step_id:
                s.status = "completed"
                s.result = result
                break
        if all(s.status == "completed" for s in self.steps):
            self.completed = True

    def mark_step_failed(self, step_id: int, reason: str = "") -> None:
        for s in self.steps:
            if s.id == step_id:
                s.status = "failed"
                s.result = reason
                break


@dataclass
class ThinkingOutput:
    reasoning: str = ""
    conclusion: str = ""
    confidence: float = 0.0


@dataclass
class ProgressReport:
    phase: str = ""
    objectives_met: list[str] = field(default_factory=list)
    objectives_remaining: list[str] = field(default_factory=list)
    progress_pct: float = 0.0
    recommendation: str = ""
    should_advance_phase: bool = False


class TaskPlanner:
    """AI-driven planning with extended thinking, re-planning, and progress evaluation."""

    def __init__(
        self,
        router: AIRouter,
        config: SaberConfig | None = None,
        knowledge: KnowledgeStore | None = None,
    ) -> None:
        self.router = router
        self._config = config
        self._knowledge = knowledge

    def _inject_prompts(self, objective: str, context: dict[str, Any]) -> str:
        if not self._config:
            return objective
        mode = str(context.get("mode", "PENTEST"))
        phase = str(context.get("phase", "RECON"))
        target = str(context.get("target", ""))
        msgs = build_prompt_messages(
            mode=mode,
            phase=phase,
            target=target,
            objective=objective,
            config=self._config,
            knowledge=self._knowledge if self._config.knowledge.enabled else None,
            extra_context={k: v for k, v in context.items() if k not in ("mode", "phase", "target")},
        )
        prefix = msgs[0].content.strip()
        if not prefix:
            return objective
        return f"{prefix}\n\n---\n\nObjective:\n{objective}"

    async def think(self, objective: str, context: dict[str, Any] | None = None) -> ThinkingOutput:
        ctx = dict(context or {})
        text = self._inject_prompts(objective, ctx)
        result = await self.router.think(text, ctx)
        return ThinkingOutput(
            reasoning=result.thinking,
            conclusion=result.output,
            confidence=0.8,
        )

    async def create_plan(
        self, objective: str, context: dict[str, Any] | None = None
    ) -> ExecutionPlan:
        ctx = dict(context or {})
        text = self._inject_prompts(objective, ctx)
        plan_result = await self.router.plan(text, ctx)

        steps: list[PlanStep] = []
        for i, raw in enumerate(plan_result.plan):
            steps.append(PlanStep(
                id=i,
                phase=raw.get("phase", "RECON"),
                skill=raw.get("skill", ""),
                tool=raw.get("tool", ""),
                args=raw.get("args", ""),
                description=raw.get("description", ""),
                expected_output=raw.get("expected_output", ""),
                success_criteria=raw.get("success_criteria", ""),
            ))

        if not steps:
            steps = [PlanStep(
                id=0,
                phase="RECON",
                description=f"Execute objective: {objective}",
            )]

        logger.info("plan_created", objective=objective[:100], steps=len(steps))
        return ExecutionPlan(objective=objective, steps=steps)

    async def replan(
        self,
        failed_step: PlanStep,
        plan: ExecutionPlan,
        context: dict[str, Any] | None = None,
    ) -> ExecutionPlan:
        ctx = context or {}
        ctx["failed_step"] = {
            "description": failed_step.description,
            "tool": failed_step.tool,
            "result": failed_step.result,
        }
        ctx["completed_steps"] = [
            s.description for s in plan.steps if s.status == "completed"
        ]

        prompt = (
            f"The following step failed: {failed_step.description}\n"
            f"Failure reason: {failed_step.result}\n"
            f"Original objective: {plan.objective}\n\n"
            "Create a revised plan that works around this failure."
        )

        new_plan = await self.create_plan(prompt, ctx)
        new_plan.revision = plan.revision + 1
        logger.info("plan_revised", revision=new_plan.revision, steps=len(new_plan.steps))
        return new_plan

    async def evaluate_progress(
        self, plan: ExecutionPlan, context: dict[str, Any] | None = None
    ) -> ProgressReport:
        completed = [s for s in plan.steps if s.status == "completed"]
        remaining = [s for s in plan.steps if s.status == "pending"]
        total = len(plan.steps) or 1

        progress_pct = len(completed) / total * 100

        summary = (
            f"Objective: {plan.objective}\n"
            f"Completed ({len(completed)}/{total}):\n"
        )
        for s in completed:
            summary += f"  - {s.description}: {s.result[:100]}\n"
        summary += f"Remaining ({len(remaining)}):\n"
        for s in remaining:
            summary += f"  - {s.description}\n"

        ctx = dict(context or {})
        mode = str(ctx.get("mode", "PENTEST"))
        phase = str(ctx.get("phase", "RECON"))
        target = str(ctx.get("target", ""))
        user_tail = (
            f"{summary}\n\n"
            "Evaluate progress. Should we advance to the next phase? "
            'Respond with JSON: {"should_advance": bool, "recommendation": str}'
        )
        if self._config:
            msgs = build_prompt_messages(
                mode=mode,
                phase=phase,
                target=target,
                objective="Progress evaluation",
                config=self._config,
                knowledge=self._knowledge if self._config.knowledge.enabled else None,
            )
            response = await self.router.generate(
                [Message(role="system", content=msgs[0].content), Message(role="user", content=user_tail)]
            )
        else:
            response = await self.router.generate([Message(role="user", content=user_tail)])

        should_advance = False
        recommendation = response.content
        try:
            parsed = json.loads(response.content)
            should_advance = parsed.get("should_advance", False)
            recommendation = parsed.get("recommendation", response.content)
        except (json.JSONDecodeError, TypeError):
            pass

        current_phase = ""
        if remaining:
            current_phase = remaining[0].phase
        elif completed:
            current_phase = completed[-1].phase

        return ProgressReport(
            phase=current_phase,
            objectives_met=[s.description for s in completed],
            objectives_remaining=[s.description for s in remaining],
            progress_pct=progress_pct,
            recommendation=recommendation,
            should_advance_phase=should_advance,
        )
