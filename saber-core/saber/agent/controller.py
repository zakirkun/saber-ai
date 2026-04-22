"""AgentController — spawns and manages primary + specialist sub-agents."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

import structlog

from saber.agent.adaptive_learning import AdaptiveLearningEngine, TargetMemoryStore
from saber.agent.decision import DecisionEngine
from saber.agent.loop import AgentLoop, SessionResult
from saber.agent.memory import MemoryStore
from saber.agent.planner import TaskPlanner
from saber.agent.user_input import UserInputProtocol
from saber.ai.router import AIRouter
from saber.config import SaberConfig
from saber.fp_check.engine import FalsePositiveEngine
from saber.knowledge.store import KnowledgeStore
from saber.session import Finding, Session, SessionManager
from saber.skills.executor import SkillExecutor
from saber.skills.registry import SkillRegistry
from saber.tools.base import BaseExecutor
from saber.tools.docker import DockerExecutor
from saber.tools.local import LocalExecutor
from saber.tools.sandbox import Sandbox
from saber.tools.toolkit import ToolDef, ToolRegistry

logger = structlog.get_logger()


@dataclass
class SharedContext:
    """Thread-safe shared context between agents."""

    target: str = ""
    scope_domains: list[str] = field(default_factory=list)
    discovered_subdomains: list[str] = field(default_factory=list)
    discovered_urls: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    auth_tokens: dict[str, str] = field(default_factory=dict)
    tech_stack: dict[str, str] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def add_finding(self, finding: Finding) -> None:
        async with self._lock:
            for existing in self.findings:
                if self._jaccard(existing.title, finding.title) > 0.75:
                    return
            self.findings.append(finding)

    async def add_subdomain(self, subdomain: str) -> None:
        async with self._lock:
            if subdomain not in self.discovered_subdomains:
                self.discovered_subdomains.append(subdomain)

    async def add_url(self, url: str) -> None:
        async with self._lock:
            if url not in self.discovered_urls:
                self.discovered_urls.append(url)

    @staticmethod
    def _jaccard(a: str, b: str) -> float:
        sa = set(a.lower().split())
        sb = set(b.lower().split())
        if not sa or not sb:
            return 0.0
        return len(sa & sb) / len(sa | sb)


@dataclass
class AgentInfo:
    id: str
    role: str
    target: str
    status: str = "running"
    iterations: int = 0


class AgentController:
    """Manages a pool of agents: one primary + multiple specialists."""

    def __init__(
        self,
        config: SaberConfig,
        session: Session,
        router: AIRouter,
        session_manager: SessionManager,
        skill_registry: SkillRegistry,
        tool_registry: ToolRegistry,
        on_output: Callable[[str], Any] | None = None,
    ) -> None:
        self.config = config
        self.session = session
        self.router = router
        self.session_mgr = session_manager
        self.skill_registry = skill_registry
        self.tool_registry = tool_registry
        self._register_custom_tools()
        self.on_output = on_output
        self.shared_context = SharedContext(target=session.target)
        self.primary_agent: AgentLoop | None = None
        self._specialist_agents: dict[str, AgentLoop] = {}
        self._agent_tasks: dict[str, asyncio.Task] = {}
        self._agent_info: dict[str, AgentInfo] = {}
        self._knowledge = KnowledgeStore(enabled=config.knowledge.enabled)
        self._learning = AdaptiveLearningEngine()
        self._target_memory = TargetMemoryStore()
        self._user_input = UserInputProtocol()

    def _register_custom_tools(self) -> None:
        """Register tools from custom_tools config."""
        path = self.config.custom_tools.ppmap_path
        if path:
            self.tool_registry.register(ToolDef(
                name="ppmap",
                command="ppmap", # Wrapper in AgentLoop handles actual call
                description="High-performance Prototype Pollution scanner (Enterprise v4.x)",
                category="exploit"
            ))

    def _create_agent(self, role: str, target: str) -> AgentLoop:
        memory = MemoryStore(self.config)
        
        # Select Executor
        if self.config.executor.type == "host":
            executor: BaseExecutor = LocalExecutor(self.config, self.session.id)
        else:
            executor = DockerExecutor(self.config, self.session.id)
            
        sandbox = Sandbox(self.config, self.session.id)
        planner = TaskPlanner(self.router, self.config, self._knowledge)
        decision = DecisionEngine(
            self.router,
            self.skill_registry,
            self.tool_registry,
            self.config,
            self._knowledge,
        )
        skill_executor = SkillExecutor(executor, memory)
        fp_engine = FalsePositiveEngine(
            self.router,
            knowledge=self._knowledge,
            config=self.config,
        )

        agent = AgentLoop(
            config=self.config,
            session=self.session,
            router=self.router,
            memory=memory,
            executor=executor,
            sandbox=sandbox,
            planner=planner,
            decision_engine=decision,
            skill_executor=skill_executor,
            tool_registry=self.tool_registry,
            session_manager=self.session_mgr,
            fp_engine=fp_engine,
            knowledge=self._knowledge,
            learning=self._learning,
            target_memory=self._target_memory,
            user_input=self._user_input,
            on_output=self.on_output,
        )
        return agent

    async def start_primary(self, objective: str) -> SessionResult:
        self.primary_agent = self._create_agent("primary", self.session.target)
        info = AgentInfo(id="primary", role="primary", target=self.session.target)
        self._agent_info["primary"] = info

        result = await self.primary_agent.run(objective)
        info.status = "completed"
        info.iterations = result.iterations
        return result

    async def spawn_agent(
        self,
        role: str,
        target: str,
        objective: str | None = None,
        skill_filter: list[str] | None = None,
    ) -> str:
        max_agents = self.config.agent.max_specialist_agents
        if len(self._specialist_agents) >= max_agents:
            raise RuntimeError(f"Maximum {max_agents} specialist agents reached")

        agent_id = f"{role}_{uuid.uuid4().hex[:6]}"
        agent = self._create_agent(role, target)
        self._specialist_agents[agent_id] = agent

        info = AgentInfo(id=agent_id, role=role, target=target)
        self._agent_info[agent_id] = info

        obj = objective or f"Perform {role} analysis on {target}"

        async def _run() -> None:
            try:
                result = await agent.run(obj)
                info.status = "completed"
                info.iterations = result.iterations
                for f in result.findings:
                    await self.shared_context.add_finding(f)
            except Exception as exc:
                info.status = "failed"
                logger.error("specialist_agent_error", agent_id=agent_id, error=str(exc))

        task = asyncio.create_task(_run())
        self._agent_tasks[agent_id] = task
        logger.info("agent_spawned", agent_id=agent_id, role=role, target=target)
        return agent_id

    async def kill_agent(self, agent_id: str) -> None:
        agent = self._specialist_agents.get(agent_id)
        if agent:
            agent.stop()
        task = self._agent_tasks.get(agent_id)
        if task and not task.done():
            task.cancel()
        if agent_id in self._agent_info:
            self._agent_info[agent_id].status = "killed"
        logger.info("agent_killed", agent_id=agent_id)

    async def broadcast(self, message: str) -> None:
        logger.info("agent_broadcast", message=message[:100])

    async def collect_findings(self) -> list[Finding]:
        return list(self.shared_context.findings)

    def list_agents(self) -> list[AgentInfo]:
        return list(self._agent_info.values())

    async def kill_all(self) -> None:
        for agent_id in list(self._specialist_agents.keys()):
            await self.kill_agent(agent_id)
