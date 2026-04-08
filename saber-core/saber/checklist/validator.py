"""Validates checklist completion before phase start."""

from __future__ import annotations

import structlog

from saber.checklist.generator import Checklist
from saber.config import SaberConfig
from saber.tools.docker import DockerExecutor

logger = structlog.get_logger()


class ChecklistValidator:
    """Auto-validates checklist items that can be verified programmatically."""

    def __init__(self, config: SaberConfig, docker: DockerExecutor | None = None) -> None:
        self.config = config
        self.docker = docker

    async def auto_validate(self, checklist: Checklist) -> Checklist:
        for item in checklist.items:
            if item.status != "pending":
                continue

            validator = self._get_validator(item.description)
            if validator:
                passed, details = await validator()
                item.status = "passed" if passed else "failed"
                item.auto_validated = True
                item.details = details

        return checklist

    def _get_validator(self, description: str):
        desc_lower = description.lower()

        if "ai provider" in desc_lower or "api key" in desc_lower:
            return self._check_ai_provider
        if "docker" in desc_lower or "container" in desc_lower:
            return self._check_docker
        if "session directory" in desc_lower or "output directories" in desc_lower:
            return self._check_workspace
        if "primary ai" in desc_lower:
            return self._check_ai_provider
        return None

    async def _check_ai_provider(self) -> tuple[bool, str]:
        provider = self.config.ai.primary
        providers_cfg = self.config.ai.providers
        cfg = getattr(providers_cfg, provider, None)
        if cfg is None:
            return False, f"Provider '{provider}' not configured"

        has_key = bool(getattr(cfg, "api_key", "") or getattr(cfg, "url", ""))
        return has_key, f"Provider: {provider}, configured: {has_key}"

    async def _check_docker(self) -> tuple[bool, str]:
        if not self.docker:
            return False, "Docker executor not available"
        try:
            running = await self.docker.is_running()
            return running, f"Container running: {running}"
        except Exception as exc:
            return False, f"Docker check failed: {exc}"

    async def _check_workspace(self) -> tuple[bool, str]:
        from pathlib import Path

        base = Path(self.config.workspace.base_dir).expanduser()
        exists = base.exists()
        return exists, f"Workspace dir exists: {exists}"
