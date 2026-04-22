"""DynamicWorkflowEngine v2.2 — autonomous phase-driven pentest orchestration.

Execution pipeline:
RECON -> ENUM -> ANALYZE -> EXPLOIT -> REPORT
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import structlog

from saber.agent.models_v2 import (
    PHASE_ORDER,
    AutonomousPhase,
    Finding,
    PentestTask,
    SharedContext,
    TaskPriority,
)
from saber.agent.ppmap_engine import PpmapEnforcementGate, PpmapExecutionVerifier
from saber.agent.scoring import ScoringEngine
from saber.agent.throttler import AdaptiveThrottler
from saber.ai.router import AIRouter
from saber.config import SaberConfig
from saber.tools.base import BaseExecutor, ExecResult
from saber.tools.caido_dispatch import is_caido_tool, run_caido_tool
from saber.tools.caido_graphql import CaidoGraphQLClient
from saber.tools.parsers import OutputType, parse_tool_output
from saber.tools.searxng import SearXNGClient

logger = structlog.get_logger()


# ---------------------------------------------------------------------------
# Execution safeguards
# ---------------------------------------------------------------------------


@dataclass
class ExecutionLimits:
    """Hard limits to prevent infinite loops and resource exhaustion."""

    max_tasks: int = 500
    max_depth: int = 10
    max_runtime: int = 3600


@dataclass
class QueuedTaskSpec:
    """Internal task envelope used before queue insertion."""

    name: str
    target: str
    tool: str
    priority: TaskPriority
    phase: AutonomousPhase
    context: dict[str, Any]
    parent_id: str | None
    depth: int


class TaskDeduplicator:
    """Prevents re-execution of identical tasks using SHA256 hashing."""

    def __init__(self) -> None:
        self._seen: set[str] = set()

    def _hash(self, name: str, target: str, tool: str) -> str:
        key = f"{name}|{target}|{tool}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def is_duplicate(self, name: str, target: str, tool: str) -> bool:
        h = self._hash(name, target, tool)
        if h in self._seen:
            return True
        self._seen.add(h)
        return False

    @property
    def count(self) -> int:
        return len(self._seen)


class CooldownTracker:
    """Exponential backoff for tools that fail repeatedly on a host."""

    def __init__(self) -> None:
        self._failures: dict[str, int] = {}
        self._cooldown_until: dict[str, float] = {}

    def _key(self, tool: str, host: str) -> str:
        return f"{tool}@{host}"

    def record_failure(self, tool: str, host: str) -> None:
        k = self._key(tool, host)
        self._failures[k] = self._failures.get(k, 0) + 1
        backoff = min(2 ** self._failures[k], 300)
        self._cooldown_until[k] = time.time() + backoff
        logger.info("cooldown_set", tool=tool, host=host, backoff_s=backoff)

    def is_cooling(self, tool: str, host: str) -> bool:
        k = self._key(tool, host)
        return time.time() < self._cooldown_until.get(k, 0)

    def clear(self, tool: str, host: str) -> None:
        k = self._key(tool, host)
        self._failures.pop(k, None)
        self._cooldown_until.pop(k, None)


# ---------------------------------------------------------------------------
# Main engine
# ---------------------------------------------------------------------------


class DynamicWorkflowEngine:
    """Autonomous pentest orchestrator with explicit phase progression."""

    _PHASE_ALIASES = {
        "RECCON": AutonomousPhase.RECON,
        "ANALYS": AutonomousPhase.ANALYZE,
    }

    _ROLE_PHASE_ALLOW: dict[str, set[AutonomousPhase]] = {
        "general": set(PHASE_ORDER),
        "recon": {AutonomousPhase.RECON, AutonomousPhase.ENUM},
        "analyze": {AutonomousPhase.ANALYZE, AutonomousPhase.REPORT},
        "exploit": {AutonomousPhase.EXPLOIT, AutonomousPhase.REPORT},
    }

    def __init__(
        self,
        config: object,
        executor: BaseExecutor,
        tool_registry: Any | None = None,
    ) -> None:
        self.config = config
        self.executor = executor
        self.tool_registry = tool_registry

        self.context = SharedContext(target="")
        self.queue: asyncio.PriorityQueue[PentestTask] = asyncio.PriorityQueue()
        self.scoring = ScoringEngine()
        self.throttler = AdaptiveThrottler()

        self.limits = ExecutionLimits()
        self.dedup = TaskDeduplicator()
        self.cooldown = CooldownTracker()

        self._tasks_executed = 0
        self._tasks_skipped = 0
        self._running = False
        self._start_time: float = 0.0
        self.concurrency_limit = 5
        self.agent_role = "general"

        self.active_tasks: set[str] = set()

        self.phase_order = list(PHASE_ORDER)
        self._phase_index = {phase: idx for idx, phase in enumerate(self.phase_order)}
        self._deferred_by_phase: dict[AutonomousPhase, list[QueuedTaskSpec]] = {
            phase: [] for phase in self.phase_order
        }

        self.ppmap_verifier = PpmapExecutionVerifier()
        self.ppmap_gate = PpmapEnforcementGate(self.dedup, [])

        self._caido: CaidoGraphQLClient | None = None
        self._searxng: SearXNGClient | None = None
        self._router: AIRouter | None = None

        # Autonomous execution-mode policy (runner can override).
        self.execution_mode = "stealth"
        self._auto_switch_to_aggressive = True

    # -----------------------------------------------------------------------
    # Phase helpers
    # -----------------------------------------------------------------------

    @staticmethod
    def _host_for_target(target: str) -> str:
        host = target
        if "://" in host:
            host = host.split("://", 1)[1]
        host = host.split("/", 1)[0]
        host = host.split(":", 1)[0]
        return host

    def _remaining_runtime(self) -> float:
        if not self._start_time:
            return float(self.limits.max_runtime)
        elapsed = time.time() - self._start_time
        return float(self.limits.max_runtime) - elapsed

    def _runtime_exceeded(self) -> bool:
        return self._remaining_runtime() <= 0

    def _normalize_phase(self, phase: AutonomousPhase | str | None) -> AutonomousPhase:
        if phase is None:
            return self.context.current_phase
        if isinstance(phase, AutonomousPhase):
            return phase
        raw = str(phase).strip().upper()
        if raw in self._PHASE_ALIASES:
            return self._PHASE_ALIASES[raw]
        try:
            return AutonomousPhase(raw)
        except ValueError:
            logger.warning(
                "unknown_phase_label",
                label=raw,
                fallback=self.context.current_phase.value,
            )
            return self.context.current_phase

    def _set_phase(self, phase: AutonomousPhase) -> None:
        self.context.mark_phase(phase)
        self.context.history.append(
            {
                "event": "phase_start",
                "phase": phase.value,
                "elapsed_seconds": round(time.time() - self._start_time, 2),
            }
        )
        logger.info("phase_start", phase=phase.value)

    def _phase_allowed_for_role(self, phase: AutonomousPhase) -> bool:
        role = (self.agent_role or "general").strip().lower()
        allow = self._ROLE_PHASE_ALLOW.get(role)
        if allow is None:
            return True
        return phase in allow

    @staticmethod
    def _normalize_execution_mode(mode: str | None) -> str:
        raw = str(mode or "stealth").strip().lower()
        return "aggressive" if raw == "aggressive" else "stealth"

    def set_execution_mode(
        self,
        mode: str,
        *,
        auto_switch_to_aggressive: bool,
    ) -> None:
        self.execution_mode = self._normalize_execution_mode(mode)
        self._auto_switch_to_aggressive = bool(auto_switch_to_aggressive)

    def _is_aggressive_mode(self) -> bool:
        return self.execution_mode == "aggressive"

    def _mode_scaled_value(self, *, stealth: int, aggressive: int) -> int:
        return aggressive if self._is_aggressive_mode() else stealth

    def _switch_execution_mode(
        self,
        new_mode: str,
        *,
        reason: str,
        phase: AutonomousPhase,
    ) -> None:
        old_mode = self.execution_mode
        normalized_new = self._normalize_execution_mode(new_mode)
        if normalized_new == old_mode:
            return

        self.execution_mode = normalized_new
        elapsed = round(time.time() - self._start_time, 2) if self._start_time else 0.0
        self.context.history.append(
            {
                "event": "mode_switch",
                "from": old_mode,
                "to": normalized_new,
                "phase": phase.value,
                "reason": reason,
                "elapsed_seconds": elapsed,
            }
        )
        logger.info(
            "execution_mode_switched",
            old_mode=old_mode,
            new_mode=normalized_new,
            phase=phase.value,
            reason=reason,
        )

    def _maybe_auto_switch_mode(self, phase: AutonomousPhase) -> None:
        if not self._auto_switch_to_aggressive:
            return
        if phase != AutonomousPhase.EXPLOIT:
            return
        if self.execution_mode == "aggressive":
            return
        self._switch_execution_mode(
            "aggressive",
            reason="phase_transition",
            phase=phase,
        )

    def _config_obj(self) -> SaberConfig | None:
        if isinstance(self.config, SaberConfig):
            return self.config
        return None

    def _caido_enabled(self) -> bool:
        cfg = self._config_obj()
        return bool(cfg and cfg.caido.enabled)

    def _is_virtual_tool(self, tool_name: str) -> bool:
        if not self.tool_registry:
            return False
        tool_def = self.tool_registry.get(tool_name)
        return bool(tool_def and tool_def.virtual)

    @staticmethod
    def _phase_supports_deep_think(phase: AutonomousPhase) -> bool:
        return phase in {AutonomousPhase.RECON, AutonomousPhase.ANALYZE}

    def _deep_think_enabled(self) -> bool:
        cfg = self._config_obj()
        if cfg is None:
            return False
        return bool(getattr(cfg.agent, "deep_think_enabled", True))

    async def _run_phase_deep_think(
        self,
        phase: AutonomousPhase,
        initial_target: str,
    ) -> None:
        if not self._phase_supports_deep_think(phase):
            return
        if not self._deep_think_enabled():
            return

        cfg = self._config_obj()
        if cfg is None:
            return

        if self._router is None:
            self._router = AIRouter(cfg)

        prompt = (
            "Provide a concise tactical plan for the current autonomous phase.\n"
            f"Phase: {phase.value}\n"
            f"Target: {initial_target}\n"
            f"Execution mode: {self.execution_mode}\n"
            f"Endpoints discovered: {len(self.context.endpoints)}\n"
            f"Findings count: {len(self.context.findings)}\n"
            f"Recent tech hints: {list(self.context.tech_stack)[:8]}\n\n"
            "Return one compact paragraph with the highest-impact next actions."
        )

        try:
            result = await self._router.think(
                prompt,
                {
                    "target": initial_target,
                    "phase": phase.value,
                    "mode": self.execution_mode,
                    "endpoints": len(self.context.endpoints),
                    "findings": len(self.context.findings),
                },
            )
        except Exception as exc:
            logger.warning(
                "phase_deep_think_failed",
                phase=phase.value,
                error=str(exc)[:200],
            )
            return

        summary = " ".join(str(result.output or result.thinking or "").split())
        if not summary:
            return
        if len(summary) > 420:
            summary = summary[:419] + "…"

        self.context.history.append(
            {
                "event": "phase_deep_think",
                "phase": phase.value,
                "summary": summary,
            }
        )
        logger.info("phase_deep_think", phase=phase.value, summary=summary[:160])

    # -----------------------------------------------------------------------
    # Task management
    # -----------------------------------------------------------------------

    async def add_task(
        self,
        name: str,
        target: str,
        tool: str,
        priority: TaskPriority,
        *,
        phase: AutonomousPhase | str | None = None,
        context: dict[str, Any] | None = None,
        parent_id: str | None = None,
        depth: int = 0,
    ) -> bool:
        spec = QueuedTaskSpec(
            name=name,
            target=target,
            tool=tool,
            priority=priority,
            phase=self._normalize_phase(phase),
            context=context or {},
            parent_id=parent_id,
            depth=depth,
        )
        return await self._submit_task_spec(spec)

    async def _submit_task_spec(self, spec: QueuedTaskSpec) -> bool:
        if not self._phase_allowed_for_role(spec.phase):
            logger.debug(
                "task_skipped_role_phase",
                role=self.agent_role,
                task=spec.name,
                phase=spec.phase.value,
            )
            self._tasks_skipped += 1
            self.context.record_task_skipped(spec.phase)
            return False

        if self.dedup.count >= self.limits.max_tasks:
            logger.warning("limit_max_tasks_reached", limit=self.limits.max_tasks)
            return False

        if spec.depth > self.limits.max_depth:
            logger.warning("limit_max_depth_reached", task=spec.name, depth=spec.depth)
            return False

        if self._runtime_exceeded():
            logger.warning("limit_max_runtime_reached")
            return False

        if self.dedup.is_duplicate(spec.name, spec.target, spec.tool):
            logger.debug("task_deduplicated", name=spec.name, target=spec.target, tool=spec.tool)
            self._tasks_skipped += 1
            self.context.record_task_skipped(spec.phase)
            return False

        if self.tool_registry and not self.tool_registry.is_available(spec.tool):
            logger.debug("task_skipped_tool_unavailable", tool=spec.tool)
            self._tasks_skipped += 1
            self.context.record_task_skipped(spec.phase)
            return False

        current_idx = self._phase_index[self.context.current_phase]
        task_idx = self._phase_index[spec.phase]

        if task_idx > current_idx:
            self._deferred_by_phase[spec.phase].append(spec)
            self.context.record_task_queued(spec.phase, deferred=True)
            logger.debug(
                "task_deferred_for_phase",
                name=spec.name,
                phase=spec.phase.value,
                current_phase=self.context.current_phase.value,
            )
            return True

        if task_idx < current_idx:
            logger.debug(
                "task_skipped_past_phase",
                name=spec.name,
                task_phase=spec.phase.value,
                current_phase=self.context.current_phase.value,
            )
            self._tasks_skipped += 1
            self.context.record_task_skipped(spec.phase)
            return False

        host = self._host_for_target(spec.target)
        if self.cooldown.is_cooling(spec.tool, host):
            logger.debug("task_skipped_cooldown", tool=spec.tool, target=spec.target)
            self._tasks_skipped += 1
            self.context.record_task_skipped(spec.phase)
            return False

        await self._enqueue_task(spec)
        return True

    async def _enqueue_task(self, spec: QueuedTaskSpec, *, from_deferred: bool = False) -> None:
        task = PentestTask(
            priority=spec.priority,
            name=spec.name,
            target=spec.target,
            tool=spec.tool,
            context=dict(spec.context),
            phase=spec.phase,
        )
        task.context["parent_id"] = spec.parent_id
        task.context["depth"] = spec.depth
        task.context["phase"] = spec.phase.value
        task.score = self.scoring.calculate_score(task, self.context)

        await self.queue.put(task)
        if not from_deferred:
            self.context.record_task_queued(spec.phase)

        logger.info(
            "task_queued",
            name=spec.name,
            target=spec.target,
            tool=spec.tool,
            phase=spec.phase.value,
            priority=spec.priority.name,
            score=task.score,
            depth=spec.depth,
            deferred=from_deferred,
        )

    async def _promote_deferred(self, phase: AutonomousPhase) -> None:
        pending = self._deferred_by_phase[phase]
        if not pending:
            return

        self._deferred_by_phase[phase] = []
        for spec in pending:
            await self._enqueue_task(spec, from_deferred=True)
        logger.info("phase_deferred_promoted", phase=phase.value, count=len(pending))

    # -----------------------------------------------------------------------
    # Worker
    # -----------------------------------------------------------------------

    async def _worker(self, worker_id: int) -> None:
        while True:
            if not self._running and self.queue.empty():
                break

            if self._runtime_exceeded():
                logger.warning("worker_stopping_runtime", worker=worker_id)
                break

            try:
                task = await asyncio.wait_for(self.queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                continue

            task_id = f"{task.phase.value}:{task.name}:{task.target}:{task.tool}"
            self.active_tasks.add(task_id)

            host = self._host_for_target(task.target)
            acquired = False
            status_code = 500
            response_time = 0.5

            try:
                is_virtual = self._is_virtual_tool(task.tool)
                cmd: list[str] | None = None
                if not is_virtual:
                    cmd = self._build_command(task)
                    if not cmd:
                        logger.warning("task_no_command", name=task.name, tool=task.tool)
                        self._tasks_skipped += 1
                        self.context.record_task_skipped(task.phase)
                        continue

                await self.throttler.acquire(host)
                acquired = True

                logger.info(
                    "task_executing",
                    name=task.name,
                    target=task.target,
                    tool=task.tool,
                    phase=task.phase.value,
                    worker=worker_id,
                )
                start = time.time()

                if is_virtual:
                    result = await self._execute_virtual_tool(task)
                else:
                    assert cmd is not None
                    result = await self.executor.exec(cmd, timeout=300)

                duration = time.time() - start
                status_code = 200 if result.exit_code == 0 else 500
                response_time = max(duration, 0.001)

                self._tasks_executed += 1
                self.context.record_task_executed(task.phase)

                if task.tool == "ppmap":
                    self.ppmap_verifier.on_task_executed(
                        task.name,
                        result.exit_code,
                        len(result.stdout or ""),
                    )

                if result.exit_code != 0:
                    self.cooldown.record_failure(task.tool, host)
                    logger.warning(
                        "task_tool_failed",
                        tool=task.tool,
                        exit=result.exit_code,
                        stderr=result.stderr[:200] if result.stderr else "",
                    )
                else:
                    self.cooldown.clear(task.tool, host)
                    if is_virtual:
                        await self._process_virtual_result(task, result)
                    else:
                        await self._process_result(task, result)

            except Exception as exc:
                logger.error("task_execution_error", name=task.name, error=str(exc))
            finally:
                if acquired:
                    self.throttler.release(
                        host,
                        status_code=status_code,
                        response_time=response_time,
                    )
                self.active_tasks.discard(task_id)
                self.queue.task_done()

    # -----------------------------------------------------------------------
    # Command building
    # -----------------------------------------------------------------------

    @staticmethod
    def _split_command(command: str) -> list[str]:
        return [part for part in (command or "").strip().split() if part]

    @staticmethod
    def _safe_int(value: Any, default: int) -> int:
        try:
            return int(value)
        except Exception:
            return default

    def _virtual_params(self, task: PentestTask) -> dict[str, Any]:
        params: dict[str, Any] = {}
        raw = task.context.get("params")
        if isinstance(raw, dict):
            params.update(raw)

        for key in (
            "query",
            "num",
            "limit",
            "host",
            "port",
            "is_tls",
            "raw_http",
            "request_id",
            "payloads",
            "parent_id",
            "allowlist",
            "denylist",
            "action",
        ):
            if key in task.context and key not in params:
                params[key] = task.context[key]

        host = self._host_for_target(task.target)
        if task.tool == "caido_list_requests":
            params.setdefault("filter", f'req.host.eq:"{host}"')
            params.setdefault("limit", 40)
        elif task.tool == "caido_get_findings":
            params.setdefault("limit", 40)
        elif task.tool == "searxng_target_intel":
            params.setdefault("query", host)
        elif task.tool == "searxng_exploit_search":
            params.setdefault("query", host)
        elif task.tool == "searxng_search":
            params.setdefault("query", task.target)

        return params

    async def _execute_caido_tool(self, task: PentestTask) -> ExecResult:
        cfg = self._config_obj()
        if cfg is None:
            return ExecResult(
                exit_code=1,
                stdout="",
                stderr="Caido tools require a loaded SaberConfig",
            )

        if self._caido is None:
            self._caido = CaidoGraphQLClient(cfg)

        params = self._virtual_params(task)
        output = await run_caido_tool(cfg, self._caido, task.tool, params)

        failed = (
            output.startswith("[CAIDO ERROR]")
            or "[CAIDO] Unknown tool" in output
            or "[CAIDO] GraphQL error" in output
        )
        return ExecResult(
            exit_code=1 if failed else 0,
            stdout=output,
            stderr=output if failed else "",
        )

    async def _execute_searxng_tool(self, task: PentestTask) -> ExecResult:
        cfg = self._config_obj()
        if cfg is None:
            return ExecResult(
                exit_code=1,
                stdout="",
                stderr="SearXNG tools require a loaded SaberConfig",
            )

        if self._searxng is None:
            self._searxng = SearXNGClient(cfg)

        params = self._virtual_params(task)
        query = str(params.get("query") or task.target).strip()
        count = max(1, min(self._safe_int(params.get("num", params.get("limit", 10)), 10), 25))

        if task.tool == "searxng_target_intel":
            results = await self._searxng.search_target_intel(query)
        elif task.tool == "searxng_exploit_search":
            results = await self._searxng.search_exploits(query)
        elif task.tool == "searxng_search":
            results = await self._searxng.search(query, num=count)
        else:
            return ExecResult(
                exit_code=1,
                stdout="",
                stderr=f"Unsupported SearXNG tool: {task.tool}",
            )

        payload = {
            "tool": task.tool,
            "query": query,
            "result_count": len(results),
            "available": self._searxng.available,
            "results": [
                {
                    "title": r.title,
                    "url": r.url,
                    "content": r.content,
                    "engine": r.engine,
                }
                for r in results
            ],
        }
        return ExecResult(exit_code=0, stdout=json.dumps(payload), stderr="")

    async def _execute_virtual_tool(self, task: PentestTask) -> ExecResult:
        if is_caido_tool(task.tool):
            return await self._execute_caido_tool(task)
        if task.tool.startswith("searxng_"):
            return await self._execute_searxng_tool(task)
        return ExecResult(
            exit_code=1,
            stdout="",
            stderr=f"No virtual handler for tool: {task.tool}",
        )

    async def _process_virtual_result(self, task: PentestTask, result: ExecResult) -> None:
        preview = (result.stdout or result.stderr or "").strip().replace("\n", " ")[:400]
        self.context.history.append(
            {
                "event": "virtual_tool_result",
                "phase": task.phase.value,
                "tool": task.tool,
                "target": task.target,
                "preview": preview,
            }
        )

        if not task.tool.startswith("searxng_"):
            return

        try:
            data = json.loads(result.stdout or "{}")
        except json.JSONDecodeError:
            return

        rows = data.get("results")
        if not isinstance(rows, list):
            return

        target_host = self._host_for_target(task.target).lower()
        if not target_host:
            return

        for row in rows:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url", "")).strip()
            if not url:
                continue
            host = (urlsplit(url).hostname or "").lower()
            if not host:
                continue
            if host == target_host or host.endswith(f".{target_host}"):
                self.context.add_endpoint(url)

    def _build_command(self, task: PentestTask) -> list[str] | None:
        tool_name = task.tool
        target = task.target
        resolver = None
        if self.tool_registry:
            candidate = getattr(self.tool_registry, "resolve_command", None)
            if callable(candidate):
                resolver = candidate

        args_templates: dict[str, str] = {
            "subfinder": "-d {target} -silent",
            "naabu": "-host {target} -silent",
            "httpx": "-u {target} -json -silent",
            "nuclei": "-u {target} -jsonl -silent",
            "katana": "-u {target} -silent -d 3",
            "ppmap": (
                "--scan-full {target}"
                if self._is_aggressive_mode()
                else "--scan {target} --no-crawl"
            ),
            "nmap": "-sV -T4 {target}" if self._is_aggressive_mode() else "-sV -T2 {target}",
            "curl": "-sI {target}",
        }

        context_template = task.context.get("args_template")
        if isinstance(context_template, str) and context_template.strip() and resolver:
            command = resolver(
                tool_name,
                context_template,
                {"target": target},
            )
            if command:
                return self._split_command(command)

        args_template = args_templates.get(tool_name)
        if args_template and resolver:
            command = resolver(
                tool_name,
                args_template,
                {"target": target},
            )
            if command:
                return self._split_command(command)

        if args_template:
            fallback = f"{tool_name} {args_template.replace('{target}', target)}"
            return self._split_command(fallback)

        if self.tool_registry:
            tool_def = self.tool_registry.get(tool_name)
            if tool_def:
                command = str(tool_def.command or "").strip()
                if not command:
                    return None
                if "{target}" in command:
                    return self._split_command(command.replace("{target}", target))
                parts = self._split_command(command)
                if not parts:
                    return None
                return [*parts, target]

        return None

    # -----------------------------------------------------------------------
    # Result processing
    # -----------------------------------------------------------------------

    async def _process_result(self, task: PentestTask, result: ExecResult) -> None:
        outputs = parse_tool_output(task.tool, result.stdout)
        depth = int(task.context.get("depth", 0)) + 1

        for out in outputs:
            if out.type == OutputType.SUBDOMAIN:
                self.context.add_endpoint(out.value)
                await self.add_task(
                    "enum_http_probe",
                    out.value,
                    "httpx",
                    TaskPriority.MEDIUM,
                    phase=AutonomousPhase.ENUM,
                    depth=depth,
                    parent_id=task.name,
                )
                await self.add_task(
                    "enum_port_scan",
                    out.value,
                    "naabu",
                    TaskPriority.MEDIUM,
                    phase=AutonomousPhase.ENUM,
                    depth=depth,
                    parent_id=task.name,
                )

            elif out.type in (OutputType.URL, OutputType.ENDPOINT):
                self.context.add_endpoint(out.value)
                if out.metadata.get("content_type"):
                    self.context.tech_stack[f"meta:{out.value}"] = out.metadata

                await self.add_task(
                    "enum_crawl",
                    out.value,
                    "katana",
                    TaskPriority.MEDIUM,
                    phase=AutonomousPhase.ENUM,
                    depth=depth,
                    parent_id=task.name,
                )

                if "?" in out.value:
                    await self.add_task(
                        "analyze_param_scan",
                        out.value,
                        "nuclei",
                        TaskPriority.HIGH,
                        phase=AutonomousPhase.ANALYZE,
                        depth=depth,
                        parent_id=task.name,
                    )
                    await self.add_task(
                        "exploit_ppmap_probe",
                        out.value,
                        "ppmap",
                        TaskPriority.HIGH,
                        phase=AutonomousPhase.EXPLOIT,
                        depth=depth,
                        parent_id=task.name,
                    )

            elif out.type == OutputType.PORT:
                host = str(out.metadata.get("host", task.target))
                port = int(out.metadata.get("port", 0))
                if port in (80, 443, 8080, 8443):
                    proto = "https" if port in (443, 8443) else "http"
                    url = f"{proto}://{host}:{port}"
                    self.context.add_endpoint(url)
                    await self.add_task(
                        "enum_http_probe",
                        url,
                        "httpx",
                        TaskPriority.MEDIUM,
                        phase=AutonomousPhase.ENUM,
                        depth=depth,
                        parent_id=task.name,
                    )

            elif out.type == OutputType.TECHNOLOGY:
                self.context.tech_stack[out.value] = {
                    "source": out.source,
                    "url": out.metadata.get("url", task.target),
                }

            elif out.type == OutputType.PARAMETER:
                await self.add_task(
                    "analyze_param_scan",
                    out.value,
                    "nuclei",
                    TaskPriority.HIGH,
                    phase=AutonomousPhase.ANALYZE,
                    depth=depth,
                    parent_id=task.name,
                )
                await self.add_task(
                    "exploit_ppmap_probe",
                    out.value,
                    "ppmap",
                    TaskPriority.HIGH,
                    phase=AutonomousPhase.EXPLOIT,
                    depth=depth,
                    parent_id=task.name,
                )

            elif out.type == OutputType.FINDING:
                severity = str(out.metadata.get("severity", "info")).lower()
                exploit_priority = (
                    TaskPriority.CRITICAL
                    if severity in {"critical", "high"}
                    else TaskPriority.HIGH
                )
                finding = Finding(
                    id=f"F-{len(self.context.findings) + 1:04d}",
                    title=out.metadata.get("name", out.value[:100]),
                    description=out.metadata.get("description", out.value),
                    severity=severity,
                    tool=out.source,
                    target=task.target,
                    parent_id=task.context.get("parent_id"),
                )
                self.context.add_finding(finding, phase=task.phase)

                if task.tool == "ppmap":
                    self.ppmap_verifier.on_finding_stored(task.name, finding.id, finding.severity)

                logger.info(
                    "finding_discovered",
                    id=finding.id,
                    severity=severity,
                    title=finding.title[:80],
                    target=task.target,
                    phase=task.phase.value,
                )

                if severity in {"critical", "high", "medium"}:
                    await self.add_task(
                        "exploit_validation",
                        task.target,
                        "curl",
                        exploit_priority,
                        phase=AutonomousPhase.EXPLOIT,
                        depth=depth,
                        parent_id=finding.id,
                        context={"severity": severity, "confidence": 0.8},
                    )

        await self._enforce_ppmap_check()

    async def _enforce_ppmap_check(self) -> None:
        for endpoint in list(self.context.endpoints):
            task_config = self.ppmap_gate.evaluate(endpoint, self.context)
            if not task_config:
                continue

            accepted = await self.add_task(
                name=task_config["name"],
                target=task_config["target"],
                tool=task_config["tool"],
                priority=task_config["priority"],
                phase=AutonomousPhase.EXPLOIT,
                context=task_config["context"],
            )
            if accepted:
                self.ppmap_verifier.on_task_created(
                    task_id=task_config["name"],
                    endpoint=task_config["target"],
                    score=int(task_config["context"].get("score", 0)),
                )

    # -----------------------------------------------------------------------
    # Seeding
    # -----------------------------------------------------------------------

    async def _seed_phase_tasks(self, phase: AutonomousPhase, initial_target: str) -> None:
        if phase == AutonomousPhase.RECON:
            await self.add_task(
                "recon_headers",
                initial_target,
                "curl",
                TaskPriority.LOW,
                phase=phase,
                context={"severity": "low", "confidence": 0.4, "exploitability": 0.2},
            )
            await self.add_task(
                "recon_service_fingerprint",
                initial_target,
                "nmap",
                TaskPriority.LOW,
                phase=phase,
            )
            if self._config_obj() is not None:
                await self.add_task(
                    "recon_target_intel",
                    initial_target,
                    "searxng_target_intel",
                    TaskPriority.LOW,
                    phase=phase,
                    context={
                        "query": self._host_for_target(initial_target),
                        "num": self._mode_scaled_value(stealth=12, aggressive=20),
                    },
                )
            return

        if phase == AutonomousPhase.ENUM:
            await self.add_task(
                "subdomain_enum",
                initial_target,
                "subfinder",
                TaskPriority.LOW,
                phase=phase,
            )
            await self.add_task(
                "port_scan",
                initial_target,
                "naabu",
                TaskPriority.LOW,
                phase=phase,
            )
            await self.add_task(
                "http_probing",
                initial_target,
                "httpx",
                TaskPriority.MEDIUM,
                phase=phase,
            )
            return

        if phase == AutonomousPhase.ANALYZE:
            targets = sorted(self.context.endpoints)
            if not targets:
                targets = [initial_target]
            analyze_cap = self._mode_scaled_value(stealth=15, aggressive=35)
            for endpoint in targets[:analyze_cap]:
                await self.add_task(
                    "analysis_nuclei_scan",
                    endpoint,
                    "nuclei",
                    TaskPriority.HIGH,
                    phase=phase,
                )

            if self._config_obj() is not None:
                host = self._host_for_target(initial_target)
                await self.add_task(
                    "analysis_public_research",
                    initial_target,
                    "searxng_search",
                    TaskPriority.LOW,
                    phase=phase,
                    context={
                        "query": f'"{host}" web security vulnerability analysis',
                        "num": self._mode_scaled_value(stealth=8, aggressive=15),
                    },
                )

            if self._caido_enabled():
                host = self._host_for_target(initial_target)
                await self.add_task(
                    "analyze_caido_requests",
                    initial_target,
                    "caido_list_requests",
                    TaskPriority.MEDIUM,
                    phase=phase,
                    context={
                        "params": {
                            "filter": f'req.host.eq:"{host}"',
                            "limit": self._mode_scaled_value(stealth=30, aggressive=80),
                        }
                    },
                )
                await self.add_task(
                    "analyze_caido_findings",
                    initial_target,
                    "caido_get_findings",
                    TaskPriority.LOW,
                    phase=phase,
                    context={
                        "params": {
                            "limit": self._mode_scaled_value(stealth=30, aggressive=80)
                        }
                    },
                )
            return

        if phase == AutonomousPhase.EXPLOIT:
            param_targets = sorted(ep for ep in self.context.endpoints if "?" in ep)
            if not param_targets:
                param_targets = sorted(self.context.endpoints)
            exploit_cap = self._mode_scaled_value(stealth=12, aggressive=30)
            for endpoint in param_targets[:exploit_cap]:
                await self.add_task(
                    "exploit_ppmap_scan",
                    endpoint,
                    "ppmap",
                    TaskPriority.HIGH,
                    phase=phase,
                )

            high_targets = {
                finding.target
                for finding in self.context.findings
                if finding.severity.lower() in {"critical", "high"}
            }
            validate_cap = self._mode_scaled_value(stealth=10, aggressive=25)
            for endpoint in sorted(high_targets)[:validate_cap]:
                await self.add_task(
                    "exploit_validation",
                    endpoint,
                    "curl",
                    TaskPriority.CRITICAL,
                    phase=phase,
                )

            if self._config_obj() is not None:
                exploit_query = self._host_for_target(initial_target)
                for finding in self.context.findings:
                    sev = (finding.severity or "").lower()
                    if sev in {"critical", "high"}:
                        exploit_query = finding.title or exploit_query
                        break

                await self.add_task(
                    "exploit_public_references",
                    initial_target,
                    "searxng_exploit_search",
                    TaskPriority.MEDIUM,
                    phase=phase,
                    context={
                        "query": exploit_query,
                        "num": self._mode_scaled_value(stealth=8, aggressive=15),
                    },
                )
            return

        # REPORT
        self.context.history.append(
            {
                "event": "report_ready",
                "phase": phase.value,
                "elapsed_seconds": round(time.time() - self._start_time, 2),
                "findings": len(self.context.findings),
                "endpoints": len(self.context.endpoints),
            }
        )

    # -----------------------------------------------------------------------
    # Legacy helper
    # -----------------------------------------------------------------------

    def _parse_subdomains(self, output: str) -> list[str]:
        return list(set(re.findall(r"(?:[a-zA-Z0-9-]+\.)+[a-z]{2,}", output)))

    # -----------------------------------------------------------------------
    # Main execution
    # -----------------------------------------------------------------------

    async def run(self, initial_target: str) -> SharedContext:
        self._running = True
        self._start_time = time.time()
        self.context.target = initial_target
        self.context.history.append(
            {
                "event": "mode_set",
                "mode": self.execution_mode,
                "auto_switch_to_aggressive": self._auto_switch_to_aggressive,
                "elapsed_seconds": 0.0,
            }
        )

        logger.info(
            "engine_starting",
            target=initial_target,
            max_tasks=self.limits.max_tasks,
            max_depth=self.limits.max_depth,
            max_runtime=self.limits.max_runtime,
            concurrency=self.concurrency_limit,
            execution_mode=self.execution_mode,
            auto_switch_to_aggressive=self._auto_switch_to_aggressive,
            phase_order=[phase.value for phase in self.phase_order],
        )

        workers = [asyncio.create_task(self._worker(i)) for i in range(self.concurrency_limit)]

        try:
            for phase in self.phase_order:
                if self._runtime_exceeded():
                    logger.warning("engine_runtime_budget_exhausted", phase=phase.value)
                    break

                if not self._phase_allowed_for_role(phase):
                    logger.debug(
                        "phase_skipped_role",
                        role=self.agent_role,
                        phase=phase.value,
                    )
                    continue

                self._set_phase(phase)
                self._maybe_auto_switch_mode(phase)
                phase_started_at = time.time()

                await self._run_phase_deep_think(phase, initial_target)

                await self._promote_deferred(phase)
                await self._seed_phase_tasks(phase, initial_target)

                remaining = self._remaining_runtime()
                if remaining <= 0:
                    logger.warning("phase_skipped_no_runtime", phase=phase.value)
                    break

                try:
                    await asyncio.wait_for(self.queue.join(), timeout=remaining)
                except asyncio.TimeoutError:
                    logger.warning(
                        "phase_timeout",
                        phase=phase.value,
                        elapsed=time.time() - phase_started_at,
                    )
                    break

                stats = self.context.phase_stats.get(phase)
                self.context.history.append(
                    {
                        "event": "phase_complete",
                        "phase": phase.value,
                        "mode": self.execution_mode,
                        "duration_seconds": round(time.time() - phase_started_at, 2),
                        "queued": stats.queued if stats else 0,
                        "executed": stats.executed if stats else 0,
                        "skipped": stats.skipped if stats else 0,
                        "findings": stats.findings if stats else 0,
                    }
                )
                logger.info("phase_complete", phase=phase.value)

        finally:
            self._running = False
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

        elapsed = time.time() - self._start_time
        logger.info(
            "engine_completed",
            target=initial_target,
            elapsed_s=round(elapsed, 1),
            tasks_executed=self._tasks_executed,
            tasks_skipped=self._tasks_skipped,
            findings=len(self.context.findings),
            endpoints=len(self.context.endpoints),
            phase_history=[phase.value for phase in self.context.phase_history],
        )

        return self.context
