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

import structlog

from saber.agent.models_v2 import SharedContext
from saber.agent.workflow_engine import DynamicWorkflowEngine, ExecutionLimits
from saber.tools.local import LocalExecutor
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
    output_path: str | None = None # path for JSON report


class AutonomousRunner:
    """Orchestrates an end-to-end autonomous penetration test.

    Lifecycle::

        1. Validate tool availability
        2. Initialise engine with limits
        3. Run engine (async)
        4. Produce structured report
    """

    def __init__(self, run_config: RunConfig) -> None:
        self.run_config = run_config
        self._context: SharedContext | None = None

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
        availability = registry.check_availability()
        avail_count = sum(1 for v in availability.values() if v)
        logger.info("tools_ready", available=avail_count, total=len(availability))

        if avail_count == 0:
            logger.error("no_tools_available")
            raise RuntimeError(
                "No external tools found on the system. "
                "Install at least subfinder, httpx, or naabu to continue."
            )

        # — Step 2: Build lightweight config shim —
        config = _build_config_shim(rc)
        executor = LocalExecutor(config, session_id=f"saber-{int(time.time())}")

        # — Step 3: Initialise engine —
        engine = DynamicWorkflowEngine(
            config=config,
            executor=executor,
            tool_registry=registry,
        )
        engine.limits = ExecutionLimits(
            max_tasks=rc.max_tasks,
            max_depth=rc.max_depth,
            max_runtime=rc.max_runtime,
        )
        engine.concurrency_limit = rc.max_concurrency

        if rc.mode == "stealth":
            engine.concurrency_limit = min(rc.max_concurrency, 3)

        # — Step 4: Execute —
        try:
            self._context = await engine.run(rc.target)
        except KeyboardInterrupt:
            logger.warning("saber_interrupted")
            engine._running = False
            self._context = engine.context

        elapsed = time.time() - start

        # — Step 5: Report —
        report = self._build_report(elapsed)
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

    def _build_report(self, elapsed: float) -> dict:
        ctx = self._context
        if not ctx:
            return {"error": "No context available"}

        return {
            "meta": {
                "target": ctx.target,
                "mode": self.run_config.mode,
                "elapsed_seconds": round(elapsed, 1),
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
            "summary": {
                "findings_count": len(ctx.findings),
                "endpoints_discovered": len(ctx.endpoints),
                "tech_stack": ctx.tech_stack,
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
        }

    def _print_summary(self, report: dict) -> None:
        meta = report.get("meta", {})
        summary = report.get("summary", {})
        findings = report.get("findings", [])

        print("\n" + "=" * 60)
        print("  SABER v2.1 — Autonomous Pentest Report")
        print("=" * 60)
        print(f"  Target:     {meta.get('target', 'N/A')}")
        print(f"  Mode:       {meta.get('mode', 'N/A')}")
        print(f"  Duration:   {meta.get('elapsed_seconds', 0)}s")
        print(f"  Endpoints:  {summary.get('endpoints_discovered', 0)}")
        print(f"  Findings:   {summary.get('findings_count', 0)}")
        print("-" * 60)

        if findings:
            sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            for f in sorted(findings, key=lambda x: sev_order.get(x["severity"], 5)):
                sev = f["severity"].upper()
                print(f"  [{sev:8s}] {f['id']} — {f['title'][:50]}")
                print(f"             Target: {f['target']}")
                print(f"             Tool:   {f['tool']}")
                print()
        else:
            print("  No findings discovered.")

        print("=" * 60 + "\n")


# ---------------------------------------------------------------------------
# Lightweight config shim
# ---------------------------------------------------------------------------

def _build_config_shim(rc: RunConfig):
    """Create a minimal config object compatible with LocalExecutor."""

    class _DockerCfg:
        command_timeout = 300

    class _ExecutorCfg:
        pass

    class _WorkspaceCfg:
        base_dir = "/tmp/saber-runs"
        default_target = rc.target

    class _Cfg:
        docker = _DockerCfg()
        executor = _ExecutorCfg()
        workspace = _WorkspaceCfg()

    return _Cfg()
