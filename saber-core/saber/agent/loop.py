"""AgentLoop — main execution loop with retry, scope enforcement, and checkpoints."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Callable

import structlog

from saber.agent.adaptive_learning import AdaptiveLearningEngine, TargetMemoryStore
from saber.agent.context_manager import ContextManager
from saber.agent.decision import Decision, DecisionContext, DecisionEngine
from saber.agent.memory import MemoryStore
from saber.agent.meta_reasoning import MetaReasoningEngine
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
from saber.session import Finding, Phase, Session, SessionManager
from saber.skills.executor import SkillExecutor
from saber.tools.base import BaseExecutor, ExecResult
from saber.tools.docker import DockerExecutor
from saber.tools.local import LocalExecutor
from saber.tools.guard import CommandGuard, GuardError
from saber.tools.ppmap import PpmapTool
from saber.tools.sandbox import Sandbox
from saber.tools.toolkit import ToolRegistry

logger = structlog.get_logger()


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


class AgentLoop:
    """Main agent execution loop — the heart of SABER.

    Integrates: PipelineEngine, MetaReasoningEngine, AdaptiveLearningEngine,
    ToolIntelligence (dedup + budgets), SupervisionLayer, ContextManager,
    WAFDetector, and UserInputProtocol.
    """

    MAX_RETRIES = 3
    MAX_REPLAN_ATTEMPTS = 3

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
        self.guard = CommandGuard(config.executor)
        self.ppmap = PpmapTool(config, executor, self.guard)
        
        self.sandbox = sandbox
        self.planner = planner
        self.decision = decision_engine
        self.skill_executor = skill_executor
        self.tool_registry = tool_registry
        self.session_mgr = session_manager
        self.fp_engine = fp_engine
        self.on_output = on_output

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
                self.memory.add_context("system", target_intel[:2000])

            self._emit(f"[THINKING] Planning for: {objective}")
            thinking = await self.planner.think(objective, {
                "target": self.session.target,
                "mode": self.session.mode,
                "phase": self.session.current_phase.value,
            })
            if thinking.reasoning:
                self._emit(f"[THINKING] {thinking.reasoning[:500]}")
            self._emit(f"[PLAN] {thinking.conclusion[:500]}")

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
                    self._emit("[HEALTH] Execution environment semi-unhealthy, attempting recovery...")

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
                            self.memory.add_context("system", ctx[:3000])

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

    async def _execute_iteration(self, iteration: int, objective: str) -> IterationResult:
        result = IterationResult(iteration=iteration, phase=self.session.current_phase.value)

        await self.context_mgr.enforce_budget(self._summarize_fn)

        reflection_ctx = self.meta.get_reflection_context()
        learning_ctx = self.learning.get_insights_for_context(
            phase=self.session.current_phase.value
        )
        pipeline_prompt = self.pipeline.get_phase_prompt()

        ctx = DecisionContext(
            target=self.session.target,
            current_phase=self.session.current_phase.value,
            mode=self.session.mode,
            recent_output=self.memory.short_term.entries[-1].content if self.memory.short_term.entries else "",
            findings_count=len(self.session.findings),
            iteration=iteration,
        )

        if self._plan and self._plan.next_step:
            step = self._plan.next_step
            extra_parts = [step.description]
            if pipeline_prompt:
                extra_parts.append(pipeline_prompt)
            if reflection_ctx:
                extra_parts.append(reflection_ctx)
            if learning_ctx:
                extra_parts.append(learning_ctx)
            ctx.user_input = "\n\n".join(extra_parts)

        decision = await self.decision.decide_next_action(ctx)
        result.action = decision.action_type

        if not decision.command and decision.action_type != "skill":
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

        if decision.action_type == "skill" and decision.skill:
            tool_name = decision.skill.name
        elif decision.tool:
            tool_name = decision.tool
        elif decision.command and decision.command.strip():
            tool_name = decision.command.strip().split()[0]
        else:
            tool_name = "unknown"

        result.tool = tool_name

        if decision.command:
            is_dup, count = self.dedup.is_duplicate(
                tool_name, decision.command, self.session.current_phase.value
            )
            if is_dup:
                result.output = f"[DEDUP] Command blocked (already ran {count}x)"
                self._emit(result.output)
                return result

            allowed, fit_msg = self.pipeline.check_tool_phase_fit(tool_name)
            if not allowed:
                result.output = f"[BLOCKED] {fit_msg}"
                self._emit(result.output)
                return result

            budget_remaining = self.pipeline.tool_budget_remaining(tool_name)
            if budget_remaining <= 0:
                result.output = f"[BUDGET] Tool '{tool_name}' has exhausted its budget for this phase"
                self._emit(result.output)
                return result

        self._emit(f"[ITER {iteration}] {decision.reasoning}")

        if decision.action_type == "skill" and decision.skill:
            output = await self._execute_skill(decision)
            result.output = output
        elif decision.command:
            output = await self._execute_command(decision)
            result.output = output
        else:
            result.output = "No actionable decision"

        result.output = self.context_mgr.cap_tool_result(result.output)

        if result.output:
            self.memory.add_context("tool", result.output[:2000])
            if self.config.workspace.save_raw_output:
                self.sandbox.save_tool_output(tool_name, result.output)

        if decision.command or (decision.action_type == "skill" and decision.skill):
            self.dedup.record(tool_name, decision.command or "", self.session.current_phase.value)
            self.pipeline.record_tool_use(tool_name)
            self.budget_tracker.record(self.session.current_phase.value, tool_name)

        step_failed = self._is_step_failure(result.output)
        success = not step_failed

        self.learning.record_tool_result(
            tool_name, success,
            phase=self.session.current_phase.value,
            context_key=self.session.current_phase.value,
        )
        self._action_log.append({
            "iteration": iteration,
            "tool": tool_name,
            "success": success,
        })

        if result.output and not step_failed:
            self._consecutive_failures = 0
            await self._analyze_and_extract_findings(result, decision)
            mentor = self.supervision.build_mentor_analysis(
                self.session.current_phase.value,
                tool_name,
                result.output[:300],
                len(result.findings),
            )
            if result.findings:
                for f in result.findings:
                    self.supervision.record_finding(
                        verified=f.verified,
                        high_confidence=f.severity in ("critical", "high"),
                    )
            self._emit(mentor)
        elif step_failed:
            self._consecutive_failures += 1

        if self._plan and self._plan.next_step:
            step = self._plan.next_step
            if step_failed:
                self._plan.mark_step_failed(step.id, result.output[:200])
                await self._try_replan(step, objective)
            else:
                self._plan.mark_step_done(step.id, result.output[:200])

        return result

    async def _analyze_and_extract_findings(
        self, result: IterationResult, decision: Decision
    ) -> None:
        fp_context = {
            "target": self.session.target,
            "phase": self.session.current_phase.value,
            "mode": self.session.mode,
            "iteration": str(result.iteration),
        }

        if self.fp_engine:
            fp_result = await self.fp_engine.analyze(
                result.tool or "unknown", result.output, fp_context
            )
            if fp_result.is_fp and fp_result.confidence >= self.config.agent.fp_threshold:
                self._emit(f"[FP] Filtered: {fp_result.reason} (conf={fp_result.confidence:.2f})")
                result.fp_filtered = True
                return

        extracted = await self._extract_findings(
            result.tool or "unknown", result.output
        )
        for finding in extracted:
            if self.fp_engine and self.fp_engine.is_duplicate(finding, self.session.findings):
                logger.debug("finding_duplicate", title=finding.title[:80])
                continue
            result.findings.append(finding)
            self._emit(f"[FINDING] [{finding.severity.upper()}] {finding.title}")
            self.pipeline.update_metrics(vulnerabilities=1)
            self.target_memory.record_vulnerability(
                self.session.target,
                {"title": finding.title, "severity": finding.severity, "url": finding.url},
            )

    async def _extract_findings(self, tool: str, output: str) -> list[Finding]:
        if len(output.strip()) < 50:
            return []

        prompt = (
            f"Tool: {tool}\nOutput (truncated):\n{output[:3000]}\n\n"
            "Extract any security findings from this output. "
            "If there are NO findings, respond with an empty JSON array [].\n"
            "Otherwise respond with a JSON array of objects:\n"
            '[{"title": "...", "severity": "critical|high|medium|low|info", '
            '"description": "...", "evidence": "...", "url": "..."}]'
        )
        try:
            response = await self.router.generate([Message(role="user", content=prompt)])
            parsed = json.loads(response.content)
            if not isinstance(parsed, list):
                return []
            findings: list[Finding] = []
            for raw in parsed[:10]:
                if not isinstance(raw, dict) or not raw.get("title"):
                    continue
                findings.append(Finding(
                    title=str(raw.get("title", "")),
                    severity=str(raw.get("severity", "info")).lower(),
                    description=str(raw.get("description", "")),
                    evidence=str(raw.get("evidence", "")),
                    url=str(raw.get("url", "")),
                    tool=tool,
                    phase=self.session.current_phase.value,
                ))
            return findings
        except Exception as exc:
            logger.debug("finding_extraction_failed", error=str(exc))
            return []

    def _is_step_failure(self, output: str) -> bool:
        if not output:
            return True
        fail_markers = [
            "command failed", "command not found", "permission denied",
            "no such file", "connection refused", "[BLOCKED]",
            "timed out", "[DEDUP]", "[BUDGET]",
        ]
        out_lower = output.lower()
        return any(m in out_lower for m in fail_markers)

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
        if not self._check_scope(decision.args.get("target", self.session.target)):
            return "[BLOCKED] Target out of scope"
        skill_result = await self.skill_executor.execute(
            decision.skill, decision.args, self.tool_registry,
        )
        return skill_result.combined_output

    async def _execute_command(self, decision: Decision) -> str:
        target = decision.args.get("target", self.session.target)
        if not self._check_scope(target):
            return "[BLOCKED] Target out of scope"

        # Apply Security Guardlines
        try:
            # Special handling for ppmap wrapper
            if decision.tool == "ppmap" or decision.command.startswith("ppmap "):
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

    async def _checkpoint(self, iteration: int) -> None:
        if not self._plan:
            return
        report = await self.planner.evaluate_progress(self._plan, {
            "target": self.session.target,
            "mode": self.session.mode,
            "phase": self.session.current_phase.value,
        })
        self._emit(f"[CHECKPOINT {iteration}] Progress: {report.progress_pct:.0f}% — {report.recommendation[:200]}")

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
        hint = response.content[:300]
        self.meta.record_reflection(iteration, hint)
        self._emit(f"[META-REFLECT] {hint}")

    async def _summarize_fn(self, text: str) -> str:
        resp = await self.router.generate([Message(
            role="user",
            content=f"Summarize this context concisely, preserving key findings and next steps:\n{text[:4000]}",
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
