"""AgentLoop — composed from lifecycle / iteration / tool / findings / supervision mixins.

Structural layout follows [airecon-promax airecon/proxy/agent](https://github.com/yuusha-project/airecon-promax/tree/main/airecon/proxy/agent)
(mixin decomposition: lifecycle, tool cycle, supervision). Public API remains ``run(objective) -> SessionResult``.
"""

from __future__ import annotations

from saber.agent.loop_findings import _LoopFindingsMixin
from saber.agent.loop_iteration import _LoopIterationMixin
from saber.agent.loop_lifecycle import _LoopLifecycleMixin
from saber.agent.loop_supervision_hooks import _LoopSupervisionHooksMixin
from saber.agent.loop_tool_exec import _LoopToolExecMixin
from saber.agent.models_loop import IterationResult, SessionResult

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
