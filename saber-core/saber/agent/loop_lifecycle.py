"""Agent session lifecycle: setup, main run loop, checkpoints, shutdown (airecon: lifecycle + context)."""

from __future__ import annotations

from typing import Any, Callable

import structlog

from saber.agent.adaptive_learning import AdaptiveLearningEngine, TargetMemoryStore
from saber.agent.context_manager import ContextManager
from saber.agent.decision import DecisionEngine
from saber.agent.memory import MemoryStore
from saber.agent.meta_reasoning import MetaReasoningEngine
from saber.agent.models_loop import SessionResult
from saber.agent.pipeline import PipelineEngine
from saber.agent.planner import ExecutionPlan, TaskPlanner
from saber.agent.supervision import SupervisionLayer
from saber.agent.tool_intelligence import CommandDedup, ToolBudgetTracker
from saber.agent.user_input import UserInputProtocol
from saber.agent.waf_detector import WAFDetector
from saber.ai.base import Message
from saber.ai.router import AIRouter
from saber.config import SaberConfig
from saber.fp_check.engine import FalsePositiveEngine
from saber.knowledge.store import KnowledgeStore
from saber.session import Phase, Session, SessionManager
from saber.skills.executor import SkillExecutor
from saber.tools.caido_graphql import CaidoGraphQLClient
from saber.tools.docker import DockerExecutor
from saber.tools.sandbox import Sandbox
from saber.tools.toolkit import ToolRegistry

logger = structlog.get_logger()


class _LoopLifecycleMixin:
    def __init__(
        self,
        config: SaberConfig,
        session: Session,
        router: AIRouter,
        memory: MemoryStore,
        executor: BaseExecutor,
        sandbox: Sandbox,
        planner: TaskPlanner,
        decision_engine: DecisionEngine,
        skill_executor: SkillExecutor,
        tool_registry: ToolRegistry,
        session_manager: SessionManager,
        fp_engine: FalsePositiveEngine | None = None,
        knowledge: KnowledgeStore | None = None,
        learning: AdaptiveLearningEngine | None = None,
        target_memory: TargetMemoryStore | None = None,
        user_input: UserInputProtocol | None = None,
        on_output: Callable[[str], Any] | None = None,
    ) -> None:
        self.config = config
        self.session = session
        self.router = router
        self.memory = memory
        self.executor = executor
        self.sandbox = sandbox
        self.planner = planner
        self.decision = decision_engine
        self.skill_executor = skill_executor
        self.tool_registry = tool_registry
        self.session_mgr = session_manager
        self.fp_engine = fp_engine
        self.on_output = on_output
        self._caido: CaidoGraphQLClient | None = None

        self.max_iterations = config.agent.max_iterations
        self.checkpoint_interval = config.agent.checkpoint_interval
        self.self_eval_interval = config.agent.self_eval_interval
        self.compress_interval = config.agent.compress_interval
        self._running = False
        self._plan: ExecutionPlan | None = None
        self._replan_count = 0
        self._consecutive_failures = 0

        self.pipeline = PipelineEngine(session)
        self.meta = MetaReasoningEngine(
            reflection_interval=config.agent.reflection_interval,
            self_consistency_calls=config.agent.consistency_calls,
        )
        self.learning = learning or AdaptiveLearningEngine()
        self.target_memory = target_memory or TargetMemoryStore()
        self.dedup = CommandDedup(repeat_limit=config.agent.repeat_tool_limit)
        self.budget_tracker = ToolBudgetTracker()
        self.supervision = SupervisionLayer()
        self.context_mgr = ContextManager(memory, max_tokens=24_000)
        self.waf_detector = WAFDetector(knowledge)
        self.user_input = user_input or UserInputProtocol()

        self._action_log: list[dict[str, Any]] = []

    def _emit(self, text: str) -> None:
        if self.on_output:
            self.on_output(text)

    async def run(self, objective: str) -> SessionResult:
        self._running = True
        result = SessionResult(session_id=self.session.id)

        try:
            if hasattr(self.executor, "ensure_container"):
                await self.executor.ensure_container() # type: ignore
            self.sandbox.initialize()
            await self.memory.initialize(self.session.id)

            target_intel = self.target_memory.get_injection_text(self.session.target)
            if target_intel:
                self.memory.add_context("system", target_intel)

            self._emit(f"[THINKING] Planning for: {objective}")
            thinking = await self.planner.think(objective, {
                "target": self.session.target,
                "mode": self.session.mode,
                "phase": self.session.current_phase.value,
            })
            if thinking.reasoning:
                self._emit(f"[THINKING] {thinking.reasoning}")
            self._emit(f"[PLAN] {thinking.conclusion}")

            self._plan = await self.planner.create_plan(objective, {
                "target": self.session.target,
                "mode": self.session.mode,
                "phase": self.session.current_phase.value,
            })

            for iteration in range(self.session.iteration, self.max_iterations):
                if not self._running:
                    break

                self.session.iteration = iteration

                if not await self.executor.is_healthy():
                    self._emit("[HEALTH] Execution environment unhealthy, attempting recovery...")

                iter_result = await self._execute_iteration(iteration, objective)
                result.iterations = iteration + 1
                result.findings.extend(iter_result.findings)

                if self.pipeline.should_transition(iteration):
                    old_phase = self.pipeline.get_current_phase()
                    self.context_mgr.compact_phase_context(old_phase.value)
                    new_phase = self.pipeline.transition()
                    self._emit(f"[PHASE] {old_phase.value} → {new_phase.value}")
                    self.session_mgr.save(self.session)

                    if new_phase.value == "EXPLOIT":
                        ctx = self.context_mgr.inject_exploit_context(self.session)
                        if ctx:
                            self.memory.add_context("system", ctx)

                if iteration % self.checkpoint_interval == 0 and iteration > 0:
                    await self._checkpoint(iteration)

                if self.meta.should_reflect(iteration):
                    await self._meta_reflect(iteration)

                if iteration % self.compress_interval == 0 and iteration > 0:
                    await self._compress_context()

                if iteration % 10 == 0 and iteration > 0:
                    self._emit(self.supervision.build_quality_scoreboard(
                        self.session.current_phase.value
                    ))

                self.session_mgr.save(self.session)

                if self._plan and self._plan.completed:
                    self._emit("[DONE] All plan steps completed.")
                    break

            result.completed = True

        except Exception as exc:
            result.error = str(exc)
            logger.error("agent_loop_error", error=str(exc))
            self._emit(f"[ERROR] {exc}")
        finally:
            self._running = False
            self.learning.save_state()
            self.target_memory.save_all()
            await self.memory.close()

        self.session.findings.extend(result.findings)
        self.session_mgr.save(self.session)
        return result

    async def _checkpoint(self, iteration: int) -> None:
        if not self._plan:
            return
        report = await self.planner.evaluate_progress(self._plan, {
            "target": self.session.target,
            "mode": self.session.mode,
            "phase": self.session.current_phase.value,
        })
        self._emit(f"[CHECKPOINT {iteration}] Progress: {report.progress_pct:.0f}% — {report.recommendation}")

        if report.should_advance_phase:
            self._advance_phase()

    def _advance_phase(self) -> None:
        phase_order = [Phase.RECON, Phase.ANALYZE, Phase.EXPLOIT, Phase.POST_EXPLOIT, Phase.REPORT]
        try:
            idx = phase_order.index(self.session.current_phase)
            if idx < len(phase_order) - 1:
                new_phase = phase_order[idx + 1]
                self.session.current_phase = new_phase
                self.session_mgr.save(self.session)
                self._emit(f"[PHASE] Advanced to {new_phase.value}")
        except ValueError:
            pass

    async def _meta_reflect(self, iteration: int) -> None:
        prompt = self.meta.build_reflection_prompt(
            phase=self.session.current_phase.value,
            recent_actions=self._action_log[-20:],
            failures=self._consecutive_failures,
            vulnerabilities_found=len(self.session.findings),
            iterations_completed=iteration,
        )
        response = await self.router.generate([Message(role="user", content=prompt)])
        hint = response.content
        self.meta.record_reflection(iteration, hint)
        self._emit(f"[META-REFLECT] {hint}")

    async def _summarize_fn(self, text: str) -> str:
        resp = await self.router.generate([Message(
            role="user",
            content=f"Summarize this context concisely, preserving key findings and next steps:\n{text}",
        )])
        return resp.content

    async def _compress_context(self) -> None:
        freed = await self.context_mgr.enforce_budget(self._summarize_fn)
        if freed > 0:
            self._emit(f"[COMPRESS] Context compressed, {freed} chars freed")
        else:
            summary = await self.memory.compress_if_needed(self._summarize_fn)
            if summary:
                self._emit("[COMPRESS] Memory compressed")

    def stop(self) -> None:
        self._running = False
