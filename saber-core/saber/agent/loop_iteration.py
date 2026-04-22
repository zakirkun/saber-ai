"""Single-iteration orchestration: decide → gates → execute → learn (airecon: tool cycle).

Further policy alignment (dedup exempt sets, stagnation / empty-response handling) may be ported
selectively from upstream ``loop_tool_cycle.py`` when stabilizing behavior post-refactor.
"""

from __future__ import annotations

from saber.agent.decision import DecisionContext
from saber.agent.models_loop import IterationResult
from saber.agent.tool_alternatives import suggest_alternative_cli_tools
from saber.tools.caido_dispatch import is_caido_tool


class _LoopIterationMixin:
    async def _execute_iteration(self, iteration: int, objective: str) -> IterationResult:
        result = IterationResult(iteration=iteration, phase=self.session.current_phase.value)

        await self.context_mgr.enforce_budget(self._summarize_fn)

        reflection_ctx = self.meta.get_reflection_context()
        learning_ctx = self.learning.get_insights_for_context(
            phase=self.session.current_phase.value
        )
        pipeline_prompt = self.pipeline.get_phase_prompt()
        phase_guidance = self._phase_guidance_text(self.session.current_phase.value)
        phase_cfg = self.pipeline.get_phase_config()
        recent_tools = [e.get("tool", "") for e in self._action_log[-6:] if e.get("tool")]

        ctx = DecisionContext(
            target=self.session.target,
            current_phase=self.session.current_phase.value,
            mode=self.session.mode,
            recent_output=(
                self.memory.short_term.entries[-1].content
                if self.memory.short_term.entries
                else ""
            ),
            findings_count=len(self.session.findings),
            iteration=iteration,
            recent_skill_names=recent_tools,
            recommended_tools=list(phase_cfg.recommended_tools),
        )

        extra_parts: list[str] = []
        if self._plan and self._plan.next_step:
            step = self._plan.next_step
            ctx.plan_step_text = (step.description or "").strip()
            if step.description:
                extra_parts.append(step.description)

        if pipeline_prompt:
            extra_parts.append(pipeline_prompt)
        if reflection_ctx:
            extra_parts.append(reflection_ctx)
        if learning_ctx:
            extra_parts.append(learning_ctx)
        if phase_guidance:
            extra_parts.append(phase_guidance)

        if extra_parts:
            ctx.user_input = "\n\n".join(extra_parts)

        decision = await self.decision.decide_next_action(ctx)
        result.action = decision.action_type

        self._apply_decision_supervision(decision)

        if decision.action_type == "skill" and decision.skill:
            tool_name = decision.skill.name
        elif decision.tool:
            tool_name = decision.tool
        elif decision.command and decision.command.strip():
            tool_name = decision.command.strip().split()[0]
        else:
            tool_name = "unknown"

        result.tool = tool_name

        if decision.command or (decision.tool and is_caido_tool(decision.tool)):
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
                result.output = (
                    f"[BUDGET] Tool '{tool_name}' has exhausted its budget "
                    "for this phase"
                )
                self._emit(result.output)
                return result

        self._emit(f"[ITER {iteration}] {decision.reasoning}")

        cmd_preview = ""
        if decision.action_type == "skill" and decision.skill:
            cmd_preview = f"skill:{decision.skill.name}"
        elif (decision.command or "").strip():
            cmd_preview = (decision.command or "").strip()
        elif decision.tool:
            if decision.args:
                args_preview = " ".join(
                    f"{k}={v}" for k, v in decision.args.items() if v is not None
                )
                cmd_preview = f"{decision.tool} {args_preview}".strip()
            else:
                cmd_preview = decision.tool
        else:
            cmd_preview = "(no command)"
        self._emit(f"[CMD] {cmd_preview}")

        if decision.action_type == "skill" and decision.skill:
            output = await self._execute_skill(decision)
            result.output = output
        elif decision.command or (decision.tool and is_caido_tool(decision.tool)):
            output = await self._execute_command(decision)
            result.output = output
        else:
            result.output = "No actionable decision"

        result.output = self.context_mgr.cap_tool_result(result.output)

        if result.output:
            self._emit(f"[OUT] {result.output}")

        if result.output:
            self.memory.add_context("tool", result.output)
            if self.config.workspace.save_raw_output:
                self.sandbox.save_tool_output(tool_name, result.output)

        if (
            decision.command
            or (decision.tool and is_caido_tool(decision.tool))
            or (decision.action_type == "skill" and decision.skill)
        ):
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
                result.output,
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
            if self._consecutive_failures >= 2:
                cli_hint = tool_name
                if decision.action_type == "skill" and decision.skill and decision.skill.tools:
                    cli_hint = decision.skill.tools[0]
                hint = suggest_alternative_cli_tools(
                    cli_hint,
                    self.session.current_phase.value,
                )
                if hint:
                    self._emit(
                        f"[HINT] Repeated failure on '{tool_name}'. "
                        "Alternatives from tooling metadata "
                        f"({self.session.current_phase.value}): {hint}"
                    )

        if self._plan and self._plan.next_step:
            step = self._plan.next_step
            if step_failed:
                self._plan.mark_step_failed(step.id, result.output)
                await self._try_replan(step, objective)
            else:
                self._plan.mark_step_done(step.id, result.output)

        return result
