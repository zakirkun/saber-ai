"""DynamicWorkflowEngine — Parallel, asynchronous orcherstration for SABER V2."""

from __future__ import annotations

import asyncio
import structlog
from typing import Set, List

from saber.agent.models_v2 import PentestTask, SharedContext, TaskPriority, Finding
from saber.agent.scoring import ScoringEngine
from saber.agent.throttler import AdaptiveThrottler
from saber.agent.payload_gen import AIPayloadGenerator
from saber.tools.base import BaseExecutor
from saber.agent.sandbox_verifier import SandboxVerifier

logger = structlog.get_logger()

class DynamicWorkflowEngine:
    """The central brain of SABER V2. Orchestrates tasks in parallel based on priority."""
    
    def __init__(self, config, executor: BaseExecutor):
        self.config = config
        self.executor = executor
        self.context = SharedContext(target=config.workspace.default_target or "")
        self.queue = asyncio.PriorityQueue()
        self.scoring = ScoringEngine()
        self.throttler = AdaptiveThrottler()
        self.active_tasks: Set[str] = set() # Track running task IDs (name+target)
        self._running = False
        self.concurrency_limit = 10 # Global limit
        self.payload_gen = AIPayloadGenerator(config.router) if hasattr(config, 'router') else None
        self.sandbox_verifier = SandboxVerifier(config, executor)

    async def add_task(self, name: str, target: str, tool: str, priority: TaskPriority, context: dict = None, parent_id: str = None):
        """Add a new task to the priority queue with parent tracking."""
        task_id = f"{name}:{target}:{tool}"
        if task_id in self.active_tasks:
            return
            
        task = PentestTask(
            priority=priority,
            name=name,
            target=target,
            tool=tool,
            context=context or {}
        )
        task.context["parent_id"] = parent_id # Track hierarchy
        # Initial scoring
        task.score = self.scoring.calculate_score(task, self.context)
        
        await self.queue.put(task)
        logger.info("task_added", name=name, target=target, priority=priority.name, score=task.score)

    async def _worker(self):
        """Worker loop that pulls tasks from the queue and executes them."""
        while self._running:
            task: PentestTask = await self.queue.get()
            try:
                task_id = f"{task.name}:{task.target}:{task.tool}"
                self.active_tasks.add(task_id)
                
                # Check Throttler (Host-specific control)
                host = task.target # Simple host extraction logic needed
                await self.throttler.acquire(host)
                
                logger.info("task_starting", name=task.name, target=task.target)
                start_time = asyncio.get_event_loop().time()
                
                # Execute Tool
                # In V2, we prefer to use the tool wrapper logic
                result = await self.executor.exec(task.tool) # Simplified for now
                
                end_time = asyncio.get_event_loop().time()
                duration = end_time - start_time
                
                # Report to Throttler
                self.throttler.release(host, status_code=200, response_time=duration)
                
                # Process result (Feedback Loop)
                await self._process_result(task, result)
                
            except Exception as e:
                logger.error("task_failed", name=task.name, error=str(e))
            finally:
                self.active_tasks.discard(task_id)
                self.queue.task_done()

    async def _process_result(self, task: PentestTask, result: any):
        """Analyze result and potentially spawn new tasks (Recursive Pentest)."""
        output = result.stdout if hasattr(result, 'stdout') else str(result)
        
        # 1. Update Context with technology fingerprints
        if "Server:" in output:
            server = output.split("Server:")[1].split("\n")[0].strip()
            self.context.update_tech(task.target, {"server": server})

        # 2. Feedback Loop: Spawning tasks based on discovery
        if task.name == "initial_recon":
            # Just found subdomains? Start probing them.
            subs = self._parse_subdomains(output)
            for sub in subs:
                self.context.add_endpoint(sub)
                await self.add_task("service_probing", sub, "naabu", TaskPriority.MEDIUM, parent_id=task.name)

        if "JSON" in output or "application/json" in output:
            await self.add_task(
                name="ppmap_scan",
                target=task.target,
                tool="ppmap",
                priority=TaskPriority.CRITICAL,
                context={"detected_type": "json"},
                parent_id=task.name
            )

        # 3. AI Exploitation Loop (gated by config.agent.allow_auto_exploit)
        if "error" in output.lower() and self.payload_gen:
            payload = await self.payload_gen.generate_payload(output, "injection_check")
            if payload:
                allow = False
                try:
                    allow = bool(getattr(self.config, "agent", {}).allow_auto_exploit) if hasattr(self.config, "agent") else False
                except Exception:
                    # backward compatible access
                    allow = bool(getattr(self.config.agent, "allow_auto_exploit", False)) if hasattr(self.config, "agent") else False

                if allow:
                    # If a sandbox verifier is configured, prefer verification before live execution
                    verified = False
                    try:
                        if hasattr(self, "sandbox_verifier") and self.sandbox_verifier:
                            verified = await self.sandbox_verifier.verify(payload, "injection_check", task.target)
                    except Exception:
                        logger.exception("sandbox_verifier_error")

                    if verified:
                        await self.add_task(
                            name="ai_exploit_attempt",
                            target=task.target,
                            tool="curl",
                            priority=TaskPriority.HIGH,
                            context={"payload": payload},
                        )
                    else:
                        # Record pending exploit payload for manual review/approval
                        try:
                            entry = {
                                "type": "ai_generated_payload",
                                "target": task.target,
                                "vuln_type": "injection_check",
                                "payload": payload,
                                "verified": False,
                                "source_task": task.name,
                            }
                            if hasattr(self.context, "history") and isinstance(self.context.history, list):
                                self.context.history.append(entry)
                            logger.info("ai_payload_pending_review", target=task.target)
                        except Exception:
                            logger.exception("failed_record_pending_payload")
                else:
                    # Record pending exploit payload for manual review/approval
                    try:
                        entry = {
                            "type": "ai_generated_payload",
                            "target": task.target,
                            "vuln_type": "injection_check",
                            "payload": payload,
                            "source_task": task.name,
                        }
                        # SharedContext.history exists per models_v2.SharedContext
                        if hasattr(self.context, "history") and isinstance(self.context.history, list):
                            self.context.history.append(entry)
                        logger.info("ai_payload_pending_review", target=task.target)
                    except Exception:
                        logger.exception("failed_record_pending_payload")

    def _parse_subdomains(self, output: str) -> List[str]:
        # Implementation of subdomain parsing from tool output
        return list(set(re.findall(r'(?:[a-zA-Z0-9-]+\.)+[a-z]{2,}', output)))

    async def run(self, initial_target: str):
        """Start the engine with Passive-First Recon strategy."""
        self._running = True
        self.context.target = initial_target
        
        # RECON V2: Phase 1 - Passive first (Subfinder)
        await self.add_task(
            name="initial_recon",
            target=initial_target,
            tool="subfinder",
            priority=TaskPriority.LOW
        )
        
        # Start Workers
        workers = [asyncio.create_task(self._worker()) for _ in range(self.concurrency_limit)]
        
        # Wait for all tasks to be completed (or stop signal)
        await self.queue.join()
        
        self._running = False
        for w in workers:
            w.cancel()
        
        logger.info("pentest_completed", target=initial_target, findings=len(self.context.findings))
