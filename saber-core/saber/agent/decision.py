"""DecisionEngine — AI-driven decision routing for tool/action selection."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import structlog

from saber.ai.base import Action, Message
from saber.ai.router import AIRouter
from saber.config import SaberConfig
from saber.knowledge.store import KnowledgeStore
from saber.prompts.catalog import build_prompt_messages
from saber.skills.loader import SkillDefinition
from saber.skills.registry import SkillRegistry
from saber.tools.toolkit import ToolRegistry

logger = structlog.get_logger()


@dataclass
class DecisionContext:
    target: str = ""
    current_phase: str = "RECON"
    mode: str = "PENTEST"
    user_input: str = ""
    recent_output: str = ""
    findings_count: int = 0
    iteration: int = 0
    available_tools: list[str] = field(default_factory=list)


@dataclass
class Decision:
    action_type: str = ""
    skill: SkillDefinition | None = None
    tool: str = ""
    command: str = ""
    args: dict[str, str] = field(default_factory=dict)
    reasoning: str = ""
    confidence: float = 0.0


class DecisionEngine:
    """Routes decisions to the appropriate AI provider and selects actions."""

    def __init__(
        self,
        router: AIRouter,
        skill_registry: SkillRegistry,
        tool_registry: ToolRegistry,
        config: SaberConfig | None = None,
        knowledge: KnowledgeStore | None = None,
    ) -> None:
        self.router = router
        self.skills = skill_registry
        self.tools = tool_registry
        self._config = config
        self._knowledge = knowledge

    async def decide_next_action(self, context: DecisionContext) -> Decision:
        if context.user_input:
            return await self._decide_from_input(context)
        return await self._decide_autonomous(context)

    async def _decide_from_input(self, context: DecisionContext) -> Decision:
        matching_skills = self.skills.search(context.user_input)

        if matching_skills:
            skill = matching_skills[0]
            logger.info("skill_matched", skill=skill.name, query=context.user_input[:80])
            return Decision(
                action_type="skill",
                skill=skill,
                reasoning=f"Matched skill '{skill.name}' from input",
                confidence=0.9,
                args={"target": context.target, "target_url": context.target, "target_domain": context.target},
            )

        return await self._ai_decide(context)

    async def _decide_autonomous(self, context: DecisionContext) -> Decision:
        phase_skills = self.skills.find_by_phase(context.current_phase)
        mode_skills = self.skills.find_by_mode(context.mode)

        candidates = list({s.name: s for s in phase_skills + mode_skills}.values())

        if not candidates:
            return await self._ai_decide(context)

        if len(candidates) == 1:
            return Decision(
                action_type="skill",
                skill=candidates[0],
                reasoning="Only matching skill for current phase/mode",
                confidence=0.8,
                args={"target": context.target, "target_url": context.target, "target_domain": context.target},
            )

        options = [
            Action(
                name=s.name,
                description=s.description,
                confidence=0.0,
            )
            for s in candidates[:5]
        ]

        chosen = await self.router.decide(options, {
            "phase": context.current_phase,
            "mode": context.mode,
            "target": context.target,
            "recent_output": context.recent_output[:500],
        })

        matched = next((s for s in candidates if s.name == chosen.name), candidates[0])
        return Decision(
            action_type="skill",
            skill=matched,
            reasoning=f"AI selected '{matched.name}' from {len(candidates)} candidates",
            confidence=0.7,
            args={"target": context.target, "target_url": context.target, "target_domain": context.target},
        )

    async def _ai_decide(self, context: DecisionContext) -> Decision:
        user_body = (
            f"Target: {context.target}\n"
            f"Phase: {context.current_phase}\n"
            f"Mode: {context.mode}\n"
            f"User request: {context.user_input}\n"
            f"Recent output: {context.recent_output[:500]}\n\n"
            "What tool or command should be run next? "
            'Respond with JSON: {"tool": "name", "args": "arguments", "reasoning": "why"}'
        )
        if self._config:
            msgs = build_prompt_messages(
                mode=context.mode,
                phase=context.current_phase,
                target=context.target,
                objective="Select the next tool or shell command for the sandbox.",
                config=self._config,
                knowledge=self._knowledge if self._config.knowledge.enabled else None,
            )
            response = await self.router.generate(
                [Message(role="system", content=msgs[0].content), Message(role="user", content=user_body)]
            )
        else:
            response = await self.router.generate([Message(role="user", content=user_body)])

        import json
        try:
            parsed = json.loads(response.content)
            return Decision(
                action_type="command",
                tool=parsed.get("tool", ""),
                command=f"{parsed.get('tool', '')} {parsed.get('args', '')}".strip(),
                reasoning=parsed.get("reasoning", ""),
                confidence=0.6,
                args={"raw": parsed.get("args", "")},
            )
        except (json.JSONDecodeError, TypeError):
            return Decision(
                action_type="command",
                tool="",
                command="",
                reasoning=response.content,
                confidence=0.3,
            )
