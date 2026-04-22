"""AutonomousRunner — single entry‐point to launch a SABER V2 pentest.

Usage
-----
    runner = AutonomousRunner(target="example.com")
    asyncio.run(runner.execute())
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import structlog

from saber.agent.models_v2 import SharedContext
from saber.agent.workflow_engine import DynamicWorkflowEngine, ExecutionLimits
from saber.config import SaberConfig, load_config
from saber.knowledge.store import KnowledgeStore
from saber.tools.base import BaseExecutor
from saber.tools.docker import DockerExecutor
from saber.tools.toolkit import ToolRegistry

logger = structlog.get_logger()


@dataclass
class RunConfig:
    """Configuration for a single autonomous run."""
    target: str
    mode: str = "stealth"          # stealth | aggressive
    max_concurrency: int = 5
    max_tasks: int = 500
    max_depth: int = 10
    max_runtime: int = 3600        # seconds
    parallel_agents: int = 1
    output_path: str | None = None # path for JSON report


class AutonomousRunner:
    """Orchestrates an end-to-end autonomous penetration test.

    Lifecycle::

        1. Validate tool availability
        2. Initialise engine with limits
        3. Run engine (async)
        4. Produce structured report
    """

    def __init__(
        self,
        run_config: RunConfig,
        config: SaberConfig | None = None,
        on_output: Callable[[str], Any] | None = None,
    ) -> None:
        requested_mode = str(run_config.mode or "").strip().lower()
        if requested_mode not in {"stealth", "aggressive"}:
            logger.warning(
                "invalid_autonomous_mode_fallback",
                requested=run_config.mode,
                fallback="stealth",
            )
        run_config.mode = "aggressive" if requested_mode == "aggressive" else "stealth"

        self.run_config = run_config
        self.config = config or load_config()
        if self.config.executor.type != "container":
            self.config = self.config.model_copy(deep=True)
            self.config.executor.type = "container"
        self._context: SharedContext | None = None
        self._agent_reports: list[dict[str, Any]] = []
        self._session_id = f"saber-run-{int(time.time())}"
        self._executor: BaseExecutor | None = None
        self._on_output = on_output
        self._last_report: dict[str, Any] | None = None

    def _initial_execution_mode(self) -> str:
        return "aggressive" if self.run_config.mode == "aggressive" else "stealth"

    def _auto_switch_to_aggressive(self) -> bool:
        return self.run_config.mode == "stealth"

    @property
    def last_report(self) -> dict[str, Any] | None:
        return self._last_report

    def _emit(self, text: str = "") -> None:
        if self._on_output is not None:
            try:
                self._on_output(text)
                return
            except Exception:
                pass
        print(text)

    async def _get_executor(self) -> BaseExecutor:
        if self._executor is None:
            self._executor = DockerExecutor(self.config, session_id=self._session_id)

        ensure = getattr(self._executor, "ensure_container", None)
        if callable(ensure):
            await ensure()

        return self._executor

    def _build_engine(
        self,
        executor: BaseExecutor,
        registry: ToolRegistry,
        *,
        role: str,
        agent_index: int,
        max_concurrency: int,
        max_tasks: int,
    ) -> DynamicWorkflowEngine:
        engine = DynamicWorkflowEngine(
            config=self.config,
            executor=executor,
            tool_registry=registry,
        )
        engine.limits = ExecutionLimits(
            max_tasks=max_tasks,
            max_depth=self.run_config.max_depth,
            max_runtime=self.run_config.max_runtime,
        )
        engine.concurrency_limit = max(1, max_concurrency)
        engine.agent_role = role
        engine.set_execution_mode(
            self._initial_execution_mode(),
            auto_switch_to_aggressive=self._auto_switch_to_aggressive(),
        )
        return engine

    async def _execute_parallel(
        self,
        executor: BaseExecutor,
        registry: ToolRegistry,
    ) -> tuple[SharedContext, list[dict[str, Any]]]:
        rc = self.run_config
        agent_count = max(1, int(rc.parallel_agents))
        roles = ["recon", "analyze", "exploit", "general"]

        per_agent_concurrency = max(1, rc.max_concurrency // agent_count)
        if rc.mode == "stealth":
            per_agent_concurrency = min(per_agent_concurrency, 2)

        per_agent_tasks = max(80, rc.max_tasks // agent_count)

        engines: list[tuple[int, str, DynamicWorkflowEngine]] = []
        for idx in range(agent_count):
            role = roles[idx % len(roles)]
            engine = self._build_engine(
                executor,
                registry,
                role=role,
                agent_index=idx,
                max_concurrency=per_agent_concurrency,
                max_tasks=per_agent_tasks,
            )
            engines.append((idx, role, engine))

        async def _run_one(
            idx: int,
            role: str,
            engine: DynamicWorkflowEngine,
        ) -> tuple[int, str, SharedContext | None, str]:
            try:
                ctx = await engine.run(rc.target)
                return idx, role, ctx, ""
            except Exception as exc:
                logger.error("parallel_agent_failed", agent=idx, role=role, error=str(exc))
                return idx, role, None, str(exc)

        runs = [
            _run_one(idx, role, engine)
            for idx, role, engine in engines
        ]
        results = await asyncio.gather(*runs)

        contexts: list[SharedContext] = []
        reports: list[dict[str, Any]] = []
        for idx, role, ctx, error in results:
            if ctx is not None:
                contexts.append(ctx)
                reports.append(
                    {
                        "agent": idx,
                        "role": role,
                        "status": "completed",
                        "findings": len(ctx.findings),
                        "endpoints": len(ctx.endpoints),
                        "phase_history": [p.value for p in ctx.phase_history],
                    }
                )
            else:
                reports.append(
                    {
                        "agent": idx,
                        "role": role,
                        "status": "failed",
                        "error": error,
                    }
                )

        if not contexts:
            raise RuntimeError("All autonomous agents failed")

        return self._merge_contexts(contexts), reports

    def _merge_contexts(self, contexts: list[SharedContext]) -> SharedContext:
        merged = SharedContext(target=self.run_config.target)

        for ctx in contexts:
            merged.endpoints.update(ctx.endpoints)

            for key, value in ctx.tech_stack.items():
                if key not in merged.tech_stack:
                    merged.tech_stack[key] = value

            for phase in ctx.phase_history:
                merged.mark_phase(phase)

            for phase, stats in ctx.phase_stats.items():
                slot = merged.phase_stats[phase]
                slot.queued += stats.queued
                slot.deferred += stats.deferred
                slot.executed += stats.executed
                slot.skipped += stats.skipped
                slot.findings += stats.findings

            merged.history.extend(ctx.history)

        seen_findings: set[tuple[str, str, str, str]] = set()
        for ctx in contexts:
            for finding in ctx.findings:
                key = (
                    finding.title.strip().lower(),
                    finding.target.strip().lower(),
                    finding.severity.strip().lower(),
                    finding.tool.strip().lower(),
                )
                if key in seen_findings:
                    continue
                seen_findings.add(key)
                merged.findings.append(finding)

        if merged.phase_history:
            merged.current_phase = merged.phase_history[-1]

        return merged

    async def execute(self) -> SharedContext:
        """Main entry-point — runs the full pentest lifecycle."""
        rc = self.run_config
        start = time.time()

        logger.info("saber_starting",
                     target=rc.target,
                     mode=rc.mode,
                     concurrency=rc.max_concurrency)

        # — Step 1: Tool registry + availability —
        registry = ToolRegistry()
        knowledge = KnowledgeStore(enabled=self.config.knowledge.enabled)
        registry.merge_from_tools_meta(knowledge)
        registry.merge_from_hackingtool_catalog()

        virtual_count = sum(1 for t in registry.list_all() if t.virtual)
        logger.info(
            "tools_ready",
            mode="container",
            total=registry.count,
            virtual=virtual_count,
        )

        # — Step 2: Build executor —
        executor = await self._get_executor()

        # — Step 3: Execute —
        try:
            if rc.parallel_agents > 1:
                logger.info("parallel_agents_enabled", count=rc.parallel_agents)
                self._context, self._agent_reports = await self._execute_parallel(
                    executor,
                    registry,
                )
            else:
                concurrency = rc.max_concurrency
                if rc.mode == "stealth":
                    concurrency = min(rc.max_concurrency, 3)

                engine = self._build_engine(
                    executor,
                    registry,
                    role="general",
                    agent_index=0,
                    max_concurrency=concurrency,
                    max_tasks=rc.max_tasks,
                )
                self._context = await engine.run(rc.target)
                self._agent_reports = [
                    {
                        "agent": 0,
                        "role": "general",
                        "status": "completed",
                        "findings": len(self._context.findings),
                        "endpoints": len(self._context.endpoints),
                        "phase_history": [p.value for p in self._context.phase_history],
                    }
                ]
        except KeyboardInterrupt:
            logger.warning("saber_interrupted")
            if self._context is None:
                self._context = SharedContext(target=rc.target)

        elapsed = time.time() - start

        # — Step 5: Report —
        report = self._build_report(elapsed)
        self._last_report = report
        self._print_summary(report)

        if rc.output_path:
            Path(rc.output_path).write_text(
                json.dumps(report, indent=2, default=str), encoding="utf-8"
            )
            logger.info("report_saved", path=rc.output_path)

        return self._context

    # -----------------------------------------------------------------------
    # Report generation
    # -----------------------------------------------------------------------

    def _mode_switches_from_history(self, ctx: SharedContext) -> list[dict[str, str]]:
        switches: list[dict[str, str]] = []
        for item in ctx.history:
            if not isinstance(item, dict):
                continue
            if item.get("event") != "mode_switch":
                continue
            switches.append(
                {
                    "from": str(item.get("from", "")),
                    "to": str(item.get("to", "")),
                    "phase": str(item.get("phase", "")),
                    "reason": str(item.get("reason", "")),
                }
            )
        return switches

    def _effective_mode(self, switches: list[dict[str, str]]) -> str:
        mode = self._initial_execution_mode()
        for switch in switches:
            target_mode = str(switch.get("to", "")).strip().lower()
            if target_mode in {"stealth", "aggressive"}:
                mode = target_mode
        return mode

    def _build_report(self, elapsed: float) -> dict:
        ctx = self._context
        if not ctx:
            return {"error": "No context available"}

        phase_history = [phase.value for phase in ctx.phase_history]
        phase_stats = {
            phase.value: {
                "queued": stats.queued,
                "deferred": stats.deferred,
                "executed": stats.executed,
                "skipped": stats.skipped,
                "findings": stats.findings,
            }
            for phase, stats in ctx.phase_stats.items()
        }
        deep_thinking = [
            {
                "phase": str(item.get("phase", "")),
                "summary": str(item.get("summary", "")),
            }
            for item in ctx.history
            if isinstance(item, dict) and item.get("event") == "phase_deep_think"
        ]
        research_events = [
            {
                "phase": str(item.get("phase", "")),
                "tool": str(item.get("tool", "")),
                "preview": str(item.get("preview", "")),
            }
            for item in ctx.history
            if isinstance(item, dict)
            and item.get("event") == "virtual_tool_result"
            and str(item.get("tool", "")).startswith("searxng_")
        ]
        mode_switches = self._mode_switches_from_history(ctx)
        mode_effective = self._effective_mode(mode_switches)

        return {
            "meta": {
                "target": ctx.target,
                "mode": self.run_config.mode,
                "mode_effective": mode_effective,
                "elapsed_seconds": round(elapsed, 1),
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "current_phase": ctx.current_phase.value,
            },
            "summary": {
                "findings_count": len(ctx.findings),
                "endpoints_discovered": len(ctx.endpoints),
                "tech_stack": ctx.tech_stack,
                "phase_history": phase_history,
            },
            "phases": {
                "order": ["RECON", "ENUM", "ANALYZE", "EXPLOIT", "REPORT"],
                "history": phase_history,
                "stats": phase_stats,
            },
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "tool": f.tool,
                    "target": f.target,
                    "description": f.description,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                }
                for f in ctx.findings
            ],
            "endpoints": sorted(ctx.endpoints),
            "agents": list(self._agent_reports),
            "cognition": {
                "deep_thinking": deep_thinking,
                "research_events": research_events,
                "mode_switches": mode_switches,
            },
        }

    def _print_summary(self, report: dict) -> None:
        meta = report.get("meta", {})
        summary = report.get("summary", {})
        phases = report.get("phases", {})
        findings = report.get("findings", [])
        cognition = report.get("cognition", {})

        self._emit("\n" + "=" * 60)
        self._emit("  SABER v2.1 — Autonomous Pentest Report")
        self._emit("=" * 60)
        self._emit(f"  Target:     {meta.get('target', 'N/A')}")
        mode = str(meta.get("mode", "N/A"))
        mode_effective = str(meta.get("mode_effective", mode))
        mode_line = f"{mode} -> {mode_effective}" if mode_effective != mode else mode
        self._emit(f"  Mode:       {mode_line}")
        self._emit(f"  Duration:   {meta.get('elapsed_seconds', 0)}s")
        self._emit(f"  Endpoints:  {summary.get('endpoints_discovered', 0)}")
        self._emit(f"  Findings:   {summary.get('findings_count', 0)}")
        agents = report.get("agents", [])
        if isinstance(agents, list) and agents:
            self._emit(f"  Agents:     {len(agents)}")
        history = phases.get("history", [])
        if history:
            self._emit(f"  Phases:     {' -> '.join(history)}")
        if isinstance(cognition, dict):
            deep = cognition.get("deep_thinking", [])
            if isinstance(deep, list) and deep:
                self._emit(f"  DeepThink:  {len(deep)} note(s)")
            mode_switches = cognition.get("mode_switches", [])
            if isinstance(mode_switches, list) and mode_switches:
                self._emit(f"  ModeSwitch: {len(mode_switches)}")
        self._emit("-" * 60)

        if isinstance(cognition, dict):
            deep = cognition.get("deep_thinking", [])
            if isinstance(deep, list):
                for note in deep[:2]:
                    if not isinstance(note, dict):
                        continue
                    phase = str(note.get("phase", "-")).upper()
                    summary_line = str(note.get("summary", "")).replace("\n", " ").strip()
                    if len(summary_line) > 90:
                        summary_line = summary_line[:89] + "…"
                    if summary_line:
                        self._emit(f"  [THINK:{phase:7s}] {summary_line}")

            if isinstance(deep, list) and deep:
                self._emit("-" * 60)

        if isinstance(agents, list) and len(agents) > 1:
            for agent in agents:
                if not isinstance(agent, dict):
                    continue
                status = str(agent.get("status", "unknown"))
                role = str(agent.get("role", "general"))
                idx = int(agent.get("agent", -1))
                findings_count = int(agent.get("findings", 0))
                endpoints_count = int(agent.get("endpoints", 0))
                self._emit(
                    f"  [agent-{idx:02d}] role={role:8s} status={status:9s} "
                    f"findings={findings_count:3d} endpoints={endpoints_count:3d}"
                )

            self._emit("-" * 60)

        phase_stats = phases.get("stats", {})
        for phase_name in phases.get("order", []):
            stat = phase_stats.get(phase_name)
            if not stat:
                continue
            self._emit(
                f"  [{phase_name:7s}] queued={stat.get('queued', 0):3d} "
                f"executed={stat.get('executed', 0):3d} "
                f"findings={stat.get('findings', 0):3d}"
            )

        if phase_stats:
            self._emit("-" * 60)

        if findings:
            sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            for f in sorted(findings, key=lambda x: sev_order.get(x["severity"], 5)):
                sev = f["severity"].upper()
                self._emit(f"  [{sev:8s}] {f['id']} — {f['title'][:50]}")
                self._emit(f"             Target: {f['target']}")
                self._emit(f"             Tool:   {f['tool']}")
                self._emit()
        else:
            self._emit("  No findings discovered.")

        self._emit("=" * 60 + "\n")


