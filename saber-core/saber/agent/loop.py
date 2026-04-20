"""AgentLoop — composed from lifecycle / iteration / tool / findings / supervision mixins.

Structural layout follows [airecon-promax airecon/proxy/agent](https://github.com/yuusha-project/airecon-promax/tree/main/airecon/proxy/agent)
(mixin decomposition: lifecycle, tool cycle, supervision). Public API remains ``run(objective) -> SessionResult``.
"""

from __future__ import annotations

import structlog
from typing import Any, Callable

# Mixins
from saber.agent.loop_findings import _LoopFindingsMixin
from saber.agent.loop_iteration import _LoopIterationMixin
from saber.agent.loop_lifecycle import _LoopLifecycleMixin
from saber.agent.loop_supervision_hooks import _LoopSupervisionHooksMixin
from saber.agent.loop_tool_exec import _LoopToolExecMixin
from saber.agent.models_loop import IterationResult, SessionResult

# Engines & Stores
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
from saber.ai.router import AIRouter
from saber.config import SaberConfig
from saber.fp_check.engine import FalsePositiveEngine
from saber.knowledge.store import KnowledgeStore
from saber.session import Session, SessionManager
from saber.skills.executor import SkillExecutor

# Tools
from saber.tools.base import BaseExecutor
from saber.tools.guard import CommandGuard
from saber.tools.ppmap import PpmapTool
from saber.tools.sandbox import Sandbox
from saber.tools.toolkit import ToolRegistry

logger = structlog.get_logger()

__all__ = ["AgentLoop", "IterationResult", "SessionResult"]


class AgentLoop(
    _LoopLifecycleMixin,
    _LoopIterationMixin,
    _LoopToolExecMixin,
    _LoopFindingsMixin,
    _LoopSupervisionHooksMixin,
):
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

    def stop(self) -> None:
        self._running = False
