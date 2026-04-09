"""DecisionEngine — AI-driven decision routing for tool/action selection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import structlog

from saber.ai.base import Action, Message
from saber.ai.router import AIRouter
from saber.config import SaberConfig
from saber.knowledge.store import KnowledgeStore
from saber.prompts.catalog import build_prompt_messages
from saber.agent.tool_alternatives import diversify_ranked_skills
from saber.skills.loader import SkillDefinition
from saber.skills.registry import SkillRegistry
from saber.tools.toolkit import ToolRegistry

logger = structlog.get_logger()

DECIDE_TOP_N = 8
_RECENT_SKILL_PENALTY = 4.0
_RECOMMENDED_TOOL_BONUS = 3.0
_KEYWORD_OVERLAP_BONUS = 0.15
_STEP_SEARCH_BONUS = 1.0


def _normalize_words(text: str) -> set[str]:
    return {
        w.lower()
        for w in re.findall(r"[a-zA-Z0-9_]+", text or "")
        if len(w) > 2
    }


def _rank_skills_for_autonomous(
    candidates: list[SkillDefinition],
    *,
    recent_output: str,
    recent_skill_names: list[str],
    recommended_tools: list[str],
    step_matched_skill_names: set[str] | None = None,
) -> list[SkillDefinition]:
    rec_set = {t.lower() for t in recommended_tools if t}
    recent_list = list(recent_skill_names or [])
    step_names = step_matched_skill_names or set()
    out_words = _normalize_words(recent_output)
    scored: list[tuple[float, str, SkillDefinition]] = []
    for s in candidates:
        score = 0.0
        stools = {t.lower() for t in (s.tools or [])}
        if stools & rec_set:
            score += _RECOMMENDED_TOOL_BONUS
        skill_words = _normalize_words(
            " ".join(
                [s.name, s.description]
                + list(s.keywords)
                + list(s.tags)
            )
        )
        overlap = len(out_words & skill_words)
        score += _KEYWORD_OVERLAP_BONUS * overlap
        if s.name in step_names:
            score += _STEP_SEARCH_BONUS
        if s.name in recent_list:
            score -= _RECENT_SKILL_PENALTY * (1 + recent_list.count(s.name))
        scored.append((score, s.name, s))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [s for _, _, s in scored]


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
    #: Recent skill/tool names from the agent action log (newest last), for repeat penalty.
    recent_skill_names: list[str] = field(default_factory=list)
    #: Pipeline recommended CLI tools for the current phase (e.g. subfinder, httpx).
    recommended_tools: list[str] = field(default_factory=list)
    #: Plan step description only (no pipeline blob). Used for keyword search bonus, not full planner text.
    plan_step_text: str = ""


@dataclass
class Decision:
    action_type: str = ""
    skill: SkillDefinition | None = None
    tool: str = ""
    command: str = ""
    #: Structured parameters (Caido tools, future native tools). Skill playbooks still use str values.
    args: dict[str, Any] = field(default_factory=dict)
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
        return await self._decide_ranked_skills(context)

    async def _decide_ranked_skills(self, context: DecisionContext) -> Decision:
        phase_skills = self.skills.find_by_phase(context.current_phase)
        mode_upper = context.mode.strip().upper()
        candidates = [
            s
            for s in phase_skills
            if not s.modes or mode_upper in {m.upper() for m in s.modes}
        ]
        if not candidates:
            candidates = list(phase_skills)

        if not candidates:
            logger.warning("no_skills_for_phase", phase=context.current_phase)
            return await self._ai_decide(context)

        step_query = (context.plan_step_text or "").strip()
        step_matched: set[str] = set()
        if step_query:
            step_matched = {s.name for s in self.skills.search(step_query)}

        ranked = _rank_skills_for_autonomous(
            candidates,
            recent_output=context.recent_output,
            recent_skill_names=context.recent_skill_names,
            recommended_tools=context.recommended_tools,
            step_matched_skill_names=step_matched,
        )

        top = diversify_ranked_skills(
            ranked,
            context.current_phase,
            limit=DECIDE_TOP_N,
            max_per_category=2,
        )
        if not top:
            return await self._ai_decide(context)

        if len(top) == 1:
            return Decision(
                action_type="skill",
                skill=top[0],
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
            for s in top
        ]

        router_ctx: dict[str, Any] = {
            "phase": context.current_phase,
            "mode": context.mode,
            "target": context.target,
            "recent_output": context.recent_output,
        }
        if (context.user_input or "").strip():
            router_ctx["planner_context"] = context.user_input or ""

        chosen = await self.router.decide(options, router_ctx)

        matched = next((s for s in top if s.name == chosen.name), top[0])
        return Decision(
            action_type="skill",
            skill=matched,
            reasoning=f"AI selected '{matched.name}' from {len(ranked)} candidates (diversified top {len(top)})",
            confidence=0.7,
            args={"target": context.target, "target_url": context.target, "target_domain": context.target},
        )

    async def _ai_decide(self, context: DecisionContext) -> Decision:
        user_body = (
            f"Target: {context.target}\n"
            f"Phase: {context.current_phase}\n"
            f"Mode: {context.mode}\n"
            f"User request: {context.user_input}\n"
            f"Recent output: {context.recent_output}\n\n"
            "What should run next? Respond with a single JSON object.\n"
            "- For a CLI tool in the Kali sandbox: "
            '{"tool": "nmap", "args": "-sV target.com", "reasoning": "..."}\n'
            "- For Caido proxy (HTTP on host, not Docker): include tool name caido_* and parameters, e.g.\n"
            '  {"tool": "caido_list_requests", "filter": '
            '\'req.host.eq:\\"target.com\\"\', "limit": 50, "reasoning": "..."}\n'
            '  {"tool": "caido_send_request", "host": "target.com", "raw_http": "GET / HTTP/1.1\\\\r\\\\n...", '
            '"is_tls": true, "port": 443, "reasoning": "..."}\n'
            "Omit unknown keys. Use valid JSON only."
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
            if not isinstance(parsed, dict):
                raise TypeError("expected JSON object")
        except (json.JSONDecodeError, TypeError):
            return Decision(
                action_type="command",
                tool="",
                command="",
                reasoning=response.content,
                confidence=0.3,
            )

        tool = str(parsed.get("tool", "") or "").strip()
        reasoning = str(parsed.get("reasoning", "") or "")
        args: dict[str, Any] = {}
        for k, v in parsed.items():
            if k in ("tool", "reasoning"):
                continue
            args[k] = v
        nested = parsed.get("parameters")
        if isinstance(nested, dict):
            for k, v in nested.items():
                args.setdefault(k, v)
        legacy = parsed.get("args")
        if isinstance(legacy, str) and legacy.strip():
            args.setdefault("raw", legacy)
        elif isinstance(legacy, dict):
            for k, v in legacy.items():
                args.setdefault(k, v)

        if context.target and "target" not in args:
            args["target"] = context.target

        cmd_parts: list[str] = []
        if tool:
            cmd_parts.append(tool)
        if isinstance(parsed.get("args"), str) and (parsed.get("args") or "").strip():
            cmd_parts.append(str(parsed.get("args")))
        command = " ".join(cmd_parts).strip()
        if not command and tool:
            command = tool

        return Decision(
            action_type="command",
            tool=tool,
            command=command,
            reasoning=reasoning,
            confidence=0.6,
            args=args,
        )
