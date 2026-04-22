"""Create config, session, registries, and AgentController (used by TUI and plain CLI)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from saber.agent.controller import AgentController
from saber.config import SaberConfig, load_config, save_config
from saber.knowledge.store import KnowledgeStore
from saber.session import Session, SessionManager
from saber.skills.registry import SkillRegistry
from saber.tools.toolkit import ToolRegistry
from saber.ai.router import AIRouter


@dataclass
class SaberRuntime:
    config: SaberConfig
    session_mgr: SessionManager
    session: Session
    router: AIRouter
    knowledge: KnowledgeStore
    skill_registry: SkillRegistry
    tool_registry: ToolRegistry
    controller: AgentController


def build_saber_runtime(
    *,
    target: str | None,
    mode: str,
    session_id: str | None,
    on_output: Callable[[str], None],
) -> SaberRuntime:
    config = load_config()
    save_config(config)
    session_mgr = SessionManager(config)

    if session_id:
        session = session_mgr.resume(session_id)
    else:
        session = session_mgr.create(target=target or "", mode=mode.upper())

    if target and target not in session.scope.in_scope:
        session.scope.in_scope.append(target)
        session_mgr.save(session)

    router = AIRouter(config)
    knowledge = KnowledgeStore(enabled=config.knowledge.enabled)
    skill_registry = SkillRegistry()
    skill_registry.load_all(knowledge)
    tool_registry = ToolRegistry()
    tool_registry.merge_from_tools_meta(knowledge)
    tool_registry.merge_from_hackingtool_catalog()

    controller = AgentController(
        config=config,
        session=session,
        router=router,
        session_manager=session_mgr,
        skill_registry=skill_registry,
        tool_registry=tool_registry,
        on_output=on_output,
    )

    return SaberRuntime(
        config=config,
        session_mgr=session_mgr,
        session=session,
        router=router,
        knowledge=knowledge,
        skill_registry=skill_registry,
        tool_registry=tool_registry,
        controller=controller,
    )
