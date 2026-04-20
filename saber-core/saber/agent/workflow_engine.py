"""DynamicWorkflowEngine v2.1 — Production-grade autonomous pentest orchestration.

Changes from v2.0:
* ExecutionLimiter (max_tasks, max_depth, max_runtime)
* Hash-based task deduplication
* Cooldown tracker for repeated failures
* Graceful shutdown when limits are exceeded
* ToolRegistry integration for command resolution
* Fault-isolated tool execution
* Structured output via parsers.py
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Set, List

import structlog

from saber.agent.models_v2 import PentestTask, SharedContext, TaskPriority, Finding
from saber.agent.scoring import ScoringEngine
from saber.agent.throttler import AdaptiveThrottler
from saber.tools.base import BaseExecutor, ExecResult
from saber.tools.parsers import parse_tool_output, ToolOutput, OutputType
from saber.agent.ppmap_engine import PpmapEnforcementGate, PpmapExecutionVerifier

logger = structlog.get_logger()


# ---------------------------------------------------------------------------
# Execution safeguards
# ---------------------------------------------------------------------------

@dataclass
class ExecutionLimits:
    """Hard limits to prevent infinite loops and resource exhaustion."""
    max_tasks: int = 500       # Total tasks allowed
    max_depth: int = 10        # Max chain depth per task lineage
    max_runtime: int = 3600    # Seconds before forced shutdown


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
        self._failures: dict[str, int] = {}    # key → failure count
        self._cooldown_until: dict[str, float] = {}  # key → timestamp

    def _key(self, tool: str, host: str) -> str:
        return f"{tool}@{host}"

    def record_failure(self, tool: str, host: str) -> None:
        k = self._key(tool, host)
        self._failures[k] = self._failures.get(k, 0) + 1
        backoff = min(2 ** self._failures[k], 300)  # max 5 min
        self._cooldown_until[k] = time.time() + backoff
        logger.info("cooldown_set", tool=tool, host=host, backoff_s=backoff)

    def is_cooling(self, tool: str, host: str) -> bool:
        k = self._key(tool, host)
        until = self._cooldown_until.get(k, 0)
        return time.time() < until

    def clear(self, tool: str, host: str) -> None:
        k = self._key(tool, host)
        self._failures.pop(k, None)
        self._cooldown_until.pop(k, None)


# ---------------------------------------------------------------------------
# Main engine
# ---------------------------------------------------------------------------

class DynamicWorkflowEngine:
    """Production-grade autonomous pentest orchestrator (v2.1).

    Responsibilities:
    * Async priority-queue based task execution
    * Tool availability checking via ToolRegistry
    * Output normalisation via parsers
    * Execution safety (limits, dedup, cooldown)
    * Feedback loop (findings → new tasks)
    """

    def __init__(self, config, executor: BaseExecutor, tool_registry=None):
        self.config = config
        self.executor = executor
        self.context = SharedContext(target="")
        self.queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
        self.scoring = ScoringEngine()
        self.throttler = AdaptiveThrottler()
        self.tool_registry = tool_registry

        # Safeguards
        self.limits = ExecutionLimits()
        self.dedup = TaskDeduplicator()
        self.cooldown = CooldownTracker()

        # Counters
        self._tasks_executed = 0
        self._tasks_skipped = 0
        self._running = False
        self._start_time: float = 0
        self.concurrency_limit = 5  # Conservative default

        # Stats
        self.active_tasks: Set[str] = set()
        
        # ppmap Multi-Signal Enforcement Engine
        self.ppmap_verifier = PpmapExecutionVerifier()
        self.ppmap_gate = PpmapEnforcementGate(self.dedup, [])

    # -----------------------------------------------------------------------
    # Task management
    # -----------------------------------------------------------------------

    async def add_task(
        self,
        name: str,
        target: str,
        tool: str,
        priority: TaskPriority,
        context: dict = None,
        parent_id: str = None,
        depth: int = 0,
    ) -> bool:
        """Add a task to the queue with full safety checks.

        Returns True if the task was accepted, False if rejected.
        """
        # 1. Global task limit
        if self.dedup.count >= self.limits.max_tasks:
            logger.warning("limit_max_tasks_reached", limit=self.limits.max_tasks)
            return False

        # 2. Depth limit
        if depth > self.limits.max_depth:
            logger.warning("limit_max_depth_reached", task=name, depth=depth)
            return False

        # 3. Runtime limit
        if self._start_time and (time.time() - self._start_time) > self.limits.max_runtime:
            logger.warning("limit_max_runtime_reached")
            return False

        # 4. Deduplication
        if self.dedup.is_duplicate(name, target, tool):
            logger.debug("task_deduplicated", name=name, target=target, tool=tool)
            self._tasks_skipped += 1
            return False

        # 5. Tool availability
        if self.tool_registry and not self.tool_registry.is_available(tool):
            logger.debug("task_skipped_tool_unavailable", tool=tool)
            self._tasks_skipped += 1
            return False

        # 6. Cooldown
        if self.cooldown.is_cooling(tool, target):
            logger.debug("task_skipped_cooldown", tool=tool, target=target)
            self._tasks_skipped += 1
            return False

        task = PentestTask(
            priority=priority,
            name=name,
            target=target,
            tool=tool,
            context=context or {},
        )
        task.context["parent_id"] = parent_id
        task.context["depth"] = depth
        task.score = self.scoring.calculate_score(task, self.context)

        await self.queue.put(task)
        logger.info("task_queued", name=name, target=target, tool=tool,
                     priority=priority.name, score=task.score, depth=depth)
        return True

    # -----------------------------------------------------------------------
    # Worker
    # -----------------------------------------------------------------------

    async def _worker(self, worker_id: int) -> None:
        """Worker loop — pulls tasks, executes tools, feeds results back."""
        while self._running:
            # Runtime check
            if self._start_time and (time.time() - self._start_time) > self.limits.max_runtime:
                logger.warning("worker_stopping_runtime", worker=worker_id)
                break

            try:
                task: PentestTask = await asyncio.wait_for(
                    self.queue.get(), timeout=5.0
                )
            except asyncio.TimeoutError:
                # No tasks available — check if we should shut down
                if self.queue.empty() and not self.active_tasks:
                    break
                continue

            task_id = f"{task.name}:{task.target}:{task.tool}"
            self.active_tasks.add(task_id)

            try:
                # Build command
                cmd = self._build_command(task)
                if not cmd:
                    logger.warning("task_no_command", name=task.name, tool=task.tool)
                    continue

                # Throttle
                host = task.target.split("/")[0] if "/" in task.target else task.target
                await self.throttler.acquire(host)

                logger.info("task_executing", name=task.name, target=task.target,
                            tool=task.tool, worker=worker_id)
                start = time.time()

                # Execute (fault-isolated)
                result: ExecResult = await self.executor.exec(cmd, timeout=300)
                duration = time.time() - start

                # Report to throttler
                status_code = 200 if result.exit_code == 0 else 500
                self.throttler.release(host, status_code=status_code, response_time=duration)

                self._tasks_executed += 1
                
                # ppmap Execution Verifier Hook
                if task.tool == "ppmap":
                    self.ppmap_verifier.on_task_executed(task.name, result.exit_code, len(result.stdout or ""))

                if result.exit_code != 0:
                    self.cooldown.record_failure(task.tool, host)
                    logger.warning("task_tool_failed", tool=task.tool, exit=result.exit_code,
                                    stderr=result.stderr[:200] if result.stderr else "")
                else:
                    self.cooldown.clear(task.tool, host)
                    # Process output
                    await self._process_result(task, result)

            except Exception as e:
                logger.error("task_execution_error", name=task.name, error=str(e))
            finally:
                self.active_tasks.discard(task_id)
                self.queue.task_done()

    # -----------------------------------------------------------------------
    # Command building
    # -----------------------------------------------------------------------

    def _build_command(self, task: PentestTask) -> list[str] | None:
        """Build the CLI command for a task using the ToolRegistry."""
        tool_name = task.tool
        target = task.target

        # Tool-specific command templates
        cmd_map = {
            "subfinder": ["subfinder", "-d", target, "-silent"],
            "naabu": ["naabu", "-host", target, "-silent"],
            "httpx": ["httpx", "-u", target, "-json", "-silent"],
            "nuclei": ["nuclei", "-u", target, "-jsonl", "-silent"],
            "katana": ["katana", "-u", target, "-silent", "-d", "3"],
            "ppmap": ["ppmap", "--scan", target, "--no-crawl"],
            "nmap": ["nmap", "-sV", "-T4", target],
            "curl": ["curl", "-sI", target],
        }

        cmd = cmd_map.get(tool_name)
        if cmd:
            return cmd

        # Fallback: try ToolRegistry
        if self.tool_registry:
            tool_def = self.tool_registry.get(tool_name)
            if tool_def:
                return [tool_def.command, target]

        return None

    # -----------------------------------------------------------------------
    # Result processing & feedback loop
    # -----------------------------------------------------------------------

    async def _process_result(self, task: PentestTask, result: ExecResult) -> None:
        """Parse results and dynamically spawn new tasks."""
        outputs = parse_tool_output(task.tool, result.stdout)
        depth = task.context.get("depth", 0) + 1

        for out in outputs:
            # Update SharedContext
            if out.type == OutputType.SUBDOMAIN:
                self.context.add_endpoint(out.value)
                await self.add_task(
                    "http_probing", out.value, "httpx",
                    TaskPriority.MEDIUM, depth=depth, parent_id=task.name,
                )

            elif out.type == OutputType.URL:
                self.context.add_endpoint(out.value)
                if out.metadata.get("content_type"):
                    self.context.tech_stack[f"meta:{out.value}"] = out.metadata
                # Crawl discovered URLs
                await self.add_task(
                    "crawl", out.value, "katana",
                    TaskPriority.MEDIUM, depth=depth, parent_id=task.name,
                )

            elif out.type == OutputType.PORT:
                host = out.metadata.get("host", task.target)
                port = out.metadata.get("port", 0)
                if port in (80, 443, 8080, 8443):
                    proto = "https" if port in (443, 8443) else "http"
                    url = f"{proto}://{host}:{port}"
                    self.context.add_endpoint(url)
                    await self.add_task(
                        "http_probing", url, "httpx",
                        TaskPriority.MEDIUM, depth=depth, parent_id=task.name,
                    )

            elif out.type == OutputType.TECHNOLOGY:
                self.context.tech_stack[out.value] = {
                    "source": out.source,
                    "url": out.metadata.get("url", task.target),
                }

            elif out.type == OutputType.PARAMETER:
                # Parameter → vulnerability scan
                await self.add_task(
                    "vuln_scan", out.value, "nuclei",
                    TaskPriority.HIGH, depth=depth, parent_id=task.name,
                )

            elif out.type == OutputType.FINDING:
                severity = out.metadata.get("severity", "info")
                finding = Finding(
                    id=f"F-{len(self.context.findings)+1:04d}",
                    title=out.metadata.get("name", out.value[:100]),
                    description=out.metadata.get("description", out.value),
                    severity=severity,
                    tool=out.source,
                    target=task.target,
                    parent_id=task.context.get("parent_id"),
                )
                self.context.add_finding(finding)
                
                # ppmap Finding Verifier Hook
                if task.tool == "ppmap":
                    self.ppmap_verifier.on_finding_stored(task.name, finding.id, finding.severity)
                    
                logger.info("finding_discovered",
                            id=finding.id, severity=severity,
                            title=finding.title[:80], target=task.target)

        # === ENFORCEMENT CHECKPOINT (runs after EVERY tool) ===
        await self._enforce_ppmap_check()

    async def _enforce_ppmap_check(self) -> None:
        """Scan all known endpoints through enforcement gate."""
        for endpoint in list(self.context.endpoints):
            task_config = self.ppmap_gate.evaluate(endpoint, self.context)
            if task_config:
                await self.add_task(
                    name=task_config["name"],
                    target=task_config["target"],
                    tool=task_config["tool"],
                    priority=task_config["priority"],
                    context=task_config["context"],
                )
                self.ppmap_verifier.on_task_created(
                    task_id=task_config["name"],
                    endpoint=task_config["target"],
                    score=task_config["context"]["score"],
                )

    # -----------------------------------------------------------------------
    # Subdomain parser (legacy compatibility)
    # -----------------------------------------------------------------------

    def _parse_subdomains(self, output: str) -> List[str]:
        return list(set(re.findall(r'(?:[a-zA-Z0-9-]+\.)+[a-z]{2,}', output)))

    # -----------------------------------------------------------------------
    # Main execution
    # -----------------------------------------------------------------------

    async def run(self, initial_target: str) -> SharedContext:
        """Start the autonomous pentest engine.

        Returns the SharedContext with all findings after execution.
        """
        self._running = True
        self._start_time = time.time()
        self.context.target = initial_target

        logger.info("engine_starting", target=initial_target,
                     max_tasks=self.limits.max_tasks,
                     max_depth=self.limits.max_depth,
                     max_runtime=self.limits.max_runtime,
                     concurrency=self.concurrency_limit)

        # Seed tasks: Passive-first recon strategy
        await self.add_task("subdomain_enum", initial_target, "subfinder", TaskPriority.LOW)
        await self.add_task("port_scan", initial_target, "naabu", TaskPriority.LOW)
        await self.add_task("http_probing", initial_target, "httpx", TaskPriority.MEDIUM)

        # Start workers
        workers = [
            asyncio.create_task(self._worker(i))
            for i in range(self.concurrency_limit)
        ]

        # Wait for completion or timeout
        try:
            await asyncio.wait_for(
                self.queue.join(),
                timeout=self.limits.max_runtime,
            )
        except asyncio.TimeoutError:
            logger.warning("engine_timeout", elapsed=time.time() - self._start_time)

        # Graceful shutdown
        self._running = False
        for w in workers:
            w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)

        elapsed = time.time() - self._start_time
        logger.info("engine_completed",
                     target=initial_target,
                     elapsed_s=round(elapsed, 1),
                     tasks_executed=self._tasks_executed,
                     tasks_skipped=self._tasks_skipped,
                     findings=len(self.context.findings),
                     endpoints=len(self.context.endpoints))

        return self.context
