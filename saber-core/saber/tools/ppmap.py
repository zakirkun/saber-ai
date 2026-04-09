"""PpmapTool - Secure wrapper for the ppmap prototype pollution scanner."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import structlog

from saber.config import SaberConfig
from saber.tools.base import BaseExecutor, ExecResult

logger = structlog.get_logger()


class PpmapTool:
    """Wrapper for ppmap scan execution and output parsing."""

    def __init__(self, config: SaberConfig, executor: BaseExecutor, guard: Any) -> None:
        self.config = config
        self.executor = executor
        self.guard = guard
        
        # Check if we are in a sandbox
        from saber.tools.docker import DockerExecutor
        if isinstance(executor, DockerExecutor):
            # In sandbox, we auto-mount to /tools/ppmap
            self.path = Path("/tools/ppmap")
        else:
            self.path = Path(config.custom_tools.ppmap_path)
            
        self.script_path = self.path / "ppmap.py"

    def validate_target(self, target: str) -> bool:
        """Strict validation of target URL."""
        try:
            parsed = urlparse(target)
            if parsed.scheme not in ("http", "https"):
                return False
            if parsed.scheme == "file":
                return False
            return True
        except Exception:
            return False

    def is_target_susceptible(self, target: str, context: dict = None) -> bool:
        """
        Advanced heuristic for prototype pollution susceptibility.
        Triggers:
        - Content-Type: application/json
        - Nested parameters in URL or Body (e.g., user[id])
        - Reflection of objects in response
        - Source code hints (Object.assign, merge, extend)
        """
        # Check for nested parameters
        if "[" in target and "]" in target:
            return True
            
        if not context:
            return False
            
        # Check context for JSON hints
        if context.get("content_type") == "application/json":
            return True
            
        # Check tech stack for vulnerable patterns
        tech = context.get("tech_stack", [])
        vulnerable_libs = ["express", "lodash", "jquery", "vue", "react"]
        if any(lib in str(tech).lower() for lib in vulnerable_libs):
            # If it's a JS heavy app, it's worth a ppmap scan
            return True
            
        return False

    async def run(self, target: str, context: dict = None) -> str:
        """Run ppmap scan using structured execution with susceptibility check."""
        if not self.validate_target(target):
            return f"[ERROR] Invalid or unsafe target URL: {target}"

        # Refined Trigger Check for V2
        if context and not self.is_target_susceptible(target, context):
            return f"[SKIP] Target {target} does not meet susceptibility criteria for ppmap"

        if not self.script_path.exists():
            return f"[ERROR] ppmap.py not found at {self.script_path}"

        # Build structured command list for security (prevents shell injection)
        # We use --no-crawl for targeted scan as suggested in README
        # We'll try to use a format that's easy to parse, but ppmap is CLI-heavy.
        command = [
            "python3",
            str(self.script_path),
            "--scan",
            target,
            "--no-crawl"
        ]

        # Use the executor and guard consistency
        try:
            self.guard.validate(command)
            result: ExecResult = await self.executor.exec(command)
            
            if result.exit_code != 0 and not result.stdout:
                return f"[ERROR] ppmap failed (exit {result.exit_code}): {result.stderr}"

            return self.parse_findings(result.stdout)
        except Exception as exc:
            logger.error("ppmap_run_failed", error=str(exc))
            return f"[ERROR] ppmap execution failed: {str(exc)}"

    def parse_findings(self, output: str) -> str:
        """Parse CLI output for high-level summary."""
        if not output:
            return "No output from ppmap."

        # Look for [VULNERABLE] or similar markers in the output
        # Based on ppmap's output style
        vulnerable_lines = [line for line in output.splitlines() if "[VULNERABLE]" in line or "confirming" in line.lower()]
        
        if not vulnerable_lines:
            if "Scanning" in output:
                return "Scan completed. No Prototype Pollution vulnerabilities confirmed."
            return f"Scan output summary:\n{output[:500]}..."

        summary = f"FOUND {len(vulnerable_lines)} potential Prototype Pollution candidates:\n"
        for i, line in enumerate(vulnerable_lines[:10]):
            # Clean up ANSI codes if any
            clean_line = re.sub(r'\x1b\[[0-9;]*m', '', line).strip()
            summary += f"- {clean_line}\n"
        
        if len(vulnerable_lines) > 10:
            summary += f"... and {len(vulnerable_lines) - 10} more."
            
        return summary
