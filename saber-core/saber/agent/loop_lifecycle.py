"""Agent session lifecycle.

Setup, main run loop, checkpoints, and shutdown
(airecon lifecycle + context alignment).
"""

from __future__ import annotations

import time
from typing import Any, Callable
from urllib.parse import urlsplit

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
from saber.tools.base import BaseExecutor
from saber.tools.caido_graphql import CaidoGraphQLClient
from saber.tools.sandbox import Sandbox
from saber.tools.searxng import SearXNGClient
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
        self._searxng: SearXNGClient | None = None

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
        self._phase_deepthink_iter: dict[str, int] = {}
        self._phase_research_iter: dict[str, int] = {}
        self._phase_guidance: dict[str, dict[str, str]] = {}

    def _emit(self, text: str) -> None:
        if self.on_output:
            self.on_output(text)

    @staticmethod
    def _one_line(text: str, limit: int = 220) -> str:
        compact = " ".join((text or "").split())
        if len(compact) <= limit:
            return compact
        return compact[: limit - 1] + "…"

    @staticmethod
    def _phase_supports_cognition(phase: str) -> bool:
        return (phase or "").strip().upper() in {"RECON", "ANALYZE"}

    @staticmethod
    def _host_from_target(target: str) -> str:
        value = (target or "").strip()
        if not value:
            return ""
        if "://" not in value:
            value = f"https://{value}"
        try:
            host = urlsplit(value).hostname or ""
        except Exception:
            host = ""
        return host.strip().lower()

    @staticmethod
    def _should_run_cadenced(
        cache: dict[str, int],
        phase: str,
        iteration: int,
        interval: int,
    ) -> bool:
        phase_key = (phase or "").upper()
        last = cache.get(phase_key)
        if last is None:
            return True
        return (iteration - last) >= max(1, interval)

    def _set_cognition_meta(
        self,
        kind: str,
        text: str,
        *,
        phase: str,
        iteration: int,
        extra: dict[str, Any] | None = None,
    ) -> None:
        if not isinstance(self.session.metadata, dict):
            self.session.metadata = {}

        cognition = self.session.metadata.setdefault("cognition", {})
        if not isinstance(cognition, dict):
            cognition = {}
            self.session.metadata["cognition"] = cognition

        payload: dict[str, Any] = {
            "phase": phase,
            "iteration": int(iteration),
            "text": text,
            "updated_at": int(time.time()),
        }
        if extra:
            payload.update(extra)
        cognition[kind] = payload

    def _phase_guidance_text(self, phase: str) -> str:
        bucket = self._phase_guidance.get((phase or "").upper(), {})
        if not isinstance(bucket, dict):
            return ""

        parts: list[str] = []
        deep = (bucket.get("deep_think") or "").strip()
        research = (bucket.get("research") or "").strip()
        if deep:
            parts.append(f"Deep thinking hint: {deep}")
        if research:
            parts.append(f"Research hint: {research}")
        return "\n".join(parts)

    def _remember_phase_guidance(self, phase: str, key: str, text: str) -> None:
        phase_key = (phase or "").upper()
        bucket = self._phase_guidance.setdefault(phase_key, {})
        bucket[key] = text

    def _emit_plan_snapshot(self) -> None:
        if not self._plan or not self._plan.steps:
            return

        self._emit(f"[PLAN] Generated {len(self._plan.steps)} step(s)")
        plan_lines: list[str] = []
        for step in self._plan.steps[:6]:
            raw = step.description or step.tool or step.skill or step.args or f"step-{step.id}"
            line = f"{step.id + 1}. [{step.phase}] {self._one_line(raw, 140)}"
            plan_lines.append(line)
            self._emit(f"[PLAN] {line}")

        phase = self.session.current_phase.value
        summary = self._one_line(" | ".join(plan_lines[:3]), 260)
        self._set_cognition_meta(
            "plan",
            summary,
            phase=phase,
            iteration=self.session.iteration,
            extra={"steps": plan_lines},
        )

    async def _run_phase_cognition(self, iteration: int, objective: str) -> None:
        phase = self.session.current_phase.value.upper()
        if not self._phase_supports_cognition(phase):
            return

        await self._run_phase_deep_think(phase, iteration, objective)
        await self._run_phase_research(phase, iteration, objective)

    async def _run_phase_deep_think(self, phase: str, iteration: int, objective: str) -> None:
        if not self.config.agent.deep_think_enabled:
            return
        if not self._should_run_cadenced(
            self._phase_deepthink_iter,
            phase,
            iteration,
            self.config.agent.deep_think_interval,
        ):
            return

        recent_output = ""
        if self.memory.short_term.entries:
            recent_output = self.memory.short_term.entries[-1].content[:1200]

        next_step = ""
        if self._plan and self._plan.next_step:
            next_step = self._plan.next_step.description

        prompt = (
            "Create a concise tactical next-step recommendation for this phase.\n"
            f"Objective: {objective}\n"
            f"Phase: {phase}\n"
            f"Target: {self.session.target}\n"
            f"Next plan step: {next_step or '-'}\n"
            f"Recent output excerpt: {recent_output or '-'}\n\n"
            f"Phase guidance:\n{self.pipeline.get_phase_prompt()}\n\n"
            "Return 1-3 concrete actions as one compact summary paragraph."
        )

        try:
            thinking = await self.planner.think(
                prompt,
                {
                    "target": self.session.target,
                    "mode": self.session.mode,
                    "phase": phase,
                    "iteration": iteration,
                },
            )
        except Exception as exc:
            logger.warning("phase_deep_think_failed", phase=phase, error=str(exc)[:200])
            return

        summary = self._one_line(thinking.conclusion or thinking.reasoning, 320)
        if not summary:
            return

        self._emit(f"[DEEP-THINK] {summary}")
        self._remember_phase_guidance(phase, "deep_think", summary)
        self._set_cognition_meta(
            "deep_think",
            summary,
            phase=phase,
            iteration=iteration,
        )
        self._phase_deepthink_iter[phase] = iteration

    def _build_research_query(self, phase: str, objective: str) -> str:
        host = self._host_from_target(self.session.target) or (self.session.target or "target")
        if phase == "RECON":
            return f'"{host}" subdomain api endpoint reconnaissance security'

        plan_hint = ""
        if self._plan and self._plan.next_step:
            plan_hint = self._one_line(self._plan.next_step.description, 80)
        tail = plan_hint or self._one_line(objective, 80)
        return f'"{host}" {tail} vulnerability analysis technique'

    async def _run_phase_research(self, phase: str, iteration: int, objective: str) -> None:
        if not self.config.agent.research_enabled:
            return
        if not self._should_run_cadenced(
            self._phase_research_iter,
            phase,
            iteration,
            self.config.agent.research_interval,
        ):
            return

        if self._searxng is None:
            self._searxng = SearXNGClient(self.config)

        query = self._build_research_query(phase, objective)
        top_k = max(1, min(int(self.config.agent.research_top_k or 5), 10))

        try:
            rows = await self._searxng.search(query, num=top_k)
        except Exception as exc:
            logger.warning("phase_research_failed", phase=phase, error=str(exc)[:200])
            return

        if not rows:
            self._set_cognition_meta(
                "research",
                "No external intel returned",
                phase=phase,
                iteration=iteration,
                extra={"query": query, "results": 0},
            )
            self._phase_research_iter[phase] = iteration
            return

        lines: list[str] = []
        for idx, row in enumerate(rows[:3], start=1):
            title = self._one_line(getattr(row, "title", ""), 90)
            url = self._one_line(getattr(row, "url", ""), 90)
            snippet = f"{idx}. {title} — {url}".strip()
            lines.append(snippet)
            self._emit(f"[RESEARCH] {snippet}")

            if url:
                self.target_memory.record_endpoint(self.session.target, url)

        if lines:
            research_blob = (
                f"External research ({phase}) query='{query}':\n"
                + "\n".join(f"- {line}" for line in lines)
            )
            self.memory.add_context("system", research_blob)

        summary = self._one_line(lines[0], 300)
        self._remember_phase_guidance(phase, "research", summary)
        self._set_cognition_meta(
            "research",
            summary,
            phase=phase,
            iteration=iteration,
            extra={"query": query, "results": len(rows)},
        )
        self._phase_research_iter[phase] = iteration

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
            self._emit_plan_snapshot()

            for iteration in range(self.session.iteration, self.max_iterations):
                if not self._running:
                    break

                self.session.iteration = iteration

                await self._run_phase_cognition(iteration, objective)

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

                self.session.metadata["token_usage"] = self.router.usage_snapshot()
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
        self.session.metadata["token_usage"] = self.router.usage_snapshot()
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
        self._emit(
            f"[CHECKPOINT {iteration}] Progress: "
            f"{report.progress_pct:.0f}% — {report.recommendation}"
        )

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
        resp = await self.router.generate(
            [
                Message(
                    role="user",
                    content=(
                        "Summarize this context concisely, preserving key findings "
                        f"and next steps:\n{text}"
                    ),
                )
            ]
        )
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
