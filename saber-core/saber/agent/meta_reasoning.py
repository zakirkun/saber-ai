"""MetaReasoningEngine — self-reflection and self-consistency for improved reasoning."""

from __future__ import annotations

import time
from typing import Any

import structlog

logger = structlog.get_logger()


class MetaReasoningEngine:
    """Self-reflection and self-consistency engine.

    Works alongside the main agent loop to improve reasoning quality
    by periodically asking the LLM to critique its own approach and
    verifying critical decisions via multiple reasoning paths.
    """

    def __init__(
        self,
        reflection_interval: int = 15,
        self_consistency_calls: int = 2,
    ) -> None:
        self.reflection_interval = reflection_interval
        self.self_consistency_calls = self_consistency_calls
        self.reflection_count = 0
        self.consistency_checks = 0
        self.hints: list[str] = []
        self._last_reflection_iteration = 0

    def should_reflect(self, current_iteration: int) -> bool:
        return (
            current_iteration - self._last_reflection_iteration
            >= self.reflection_interval
        )

    def build_reflection_prompt(
        self,
        phase: str,
        recent_actions: list[dict[str, Any]],
        failures: int,
        vulnerabilities_found: int,
        iterations_completed: int,
    ) -> str:
        action_summary = "\n".join(
            f"- iter {a.get('iteration', '?')}: tool={a.get('tool', '?')}, "
            f"success={a.get('success', False)}"
            for a in recent_actions[-20:]
        )

        return (
            "META-REASONING REFLECTION\n"
            "You are analyzing your own recent reasoning and tool usage as a "
            "security testing AI. Critique your approach honestly.\n\n"
            f"Phase: {phase}\n"
            f"Iterations completed: {iterations_completed}\n"
            f"Vulnerabilities found: {vulnerabilities_found}\n"
            f"Recent failures: {failures}\n\n"
            f"Recent tool actions:\n{action_summary}\n\n"
            "Questions to answer:\n"
            "1. Are you stuck in a repetitive pattern?\n"
            "2. Are you using the right tools for this phase?\n"
            "3. What assumptions have you made that might be wrong?\n"
            "4. What different approach should you try next?\n"
            "5. Based on what you've learned so far, what is the single most "
            "important thing to focus on in the next 5 iterations?\n\n"
            "Answer concisely. Provide ONE concrete action to take next."
        )

    def record_reflection(self, iteration: int, hint: str) -> None:
        self.hints.append(hint)
        if len(self.hints) > 5:
            self.hints = self.hints[-5:]
        self.reflection_count += 1
        self._last_reflection_iteration = iteration
        logger.info("meta_reflection", count=self.reflection_count, hint=hint[:120])

    def get_reflection_context(self) -> str | None:
        if not self.hints:
            return None
        lines = ["Your previous self-reflections identified these insights:"]
        for i, h in enumerate(self.hints, 1):
            lines.append(f"{i}. {h}")
        return "\n".join(lines)

    def needs_consistency_check(self, decision_type: str) -> bool:
        return decision_type in (
            "vulnerability_severity",
            "vulnerability_classification",
            "exploit_path",
            "final_report",
        )

    def build_consistency_check_prompt(
        self,
        question: str,
        initial_answer: str,
        context: dict[str, Any] | None = None,
    ) -> str:
        ctx_str = ""
        if context:
            ctx_str = "\n".join(f"- {k}: {v}" for k, v in context.items())

        return (
            "SELF-CONSISTENCY CHECK\n"
            "You previously reasoned about this question:\n"
            f"{question}\n\n"
            f"Your initial answer was: {initial_answer}\n\n"
            f"{f'Context:{chr(10)}{ctx_str}{chr(10)}{chr(10)}' if ctx_str else ''}"
            "Re-analyze this question using a DIFFERENT reasoning path.\n"
            "Start from different assumptions. Think from another angle.\n"
            "Do NOT try to agree with your initial answer — be independent.\n"
            "If your new conclusion is different, explain why.\n"
            "If it agrees, confirm why you're confident.\n"
            "Answer: ..."
        )

    def merge_consistency_results(
        self,
        initial: str,
        alternatives: list[str],
    ) -> str:
        all_answers = [initial] + alternatives
        most_common = max(set(all_answers), key=all_answers.count)
        self.consistency_checks += 1

        if all(a == most_common for a in all_answers):
            logger.info(
                "consistency_check_passed",
                paths=len(all_answers),
                consensus=most_common[:100],
            )
        else:
            logger.warning(
                "consistency_check_diverged",
                paths=len(all_answers),
                consensus=most_common[:80],
                initial=initial[:80],
            )
        return most_common

    def get_stats(self) -> dict[str, Any]:
        return {
            "reflections": self.reflection_count,
            "consistency_checks": self.consistency_checks,
            "active_hints": len(self.hints),
        }
