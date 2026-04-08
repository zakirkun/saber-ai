"""Active verification of findings using alternative techniques."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import structlog

from saber.fp_check.engine import VerificationResult
from saber.session import Finding
from saber.tools.docker import DockerExecutor

logger = structlog.get_logger()


@dataclass
class VerificationStrategy:
    finding_type: str
    tool: str
    command_template: str
    success_pattern: str


STRATEGIES: list[VerificationStrategy] = [
    VerificationStrategy(
        finding_type="sqli",
        tool="ghauri",
        command_template="ghauri -u {url} --batch --dbs",
        success_pattern="available databases",
    ),
    VerificationStrategy(
        finding_type="xss",
        tool="dalfox",
        command_template="dalfox url {url} --silence",
        success_pattern="[POC]",
    ),
    VerificationStrategy(
        finding_type="ssl",
        tool="testssl",
        command_template="testssl.sh --quiet {url}",
        success_pattern="VULNERABLE",
    ),
]


class FindingVerifier:
    """Actively re-verifies findings using a different tool/technique."""

    def __init__(self, docker: DockerExecutor) -> None:
        self.docker = docker

    async def verify(self, finding: Finding, context: dict[str, Any] | None = None) -> VerificationResult:
        strategy = self._find_strategy(finding)
        if not strategy:
            return VerificationResult(
                verified=False,
                method="none",
                details="No verification strategy available for this finding type",
            )

        url = finding.url or context.get("target", "") if context else finding.url
        if not url:
            return VerificationResult(
                verified=False, method="none", details="No URL available for verification"
            )

        command = strategy.command_template.format(url=url)
        logger.info("verifying_finding", finding_id=finding.id, tool=strategy.tool)

        result = await self.docker.exec(command, timeout=300)

        verified = strategy.success_pattern.lower() in result.stdout.lower()
        return VerificationResult(
            verified=verified,
            method=f"cross-validation with {strategy.tool}",
            details=result.stdout[:500] if verified else result.stderr[:500],
        )

    def _find_strategy(self, finding: Finding) -> VerificationStrategy | None:
        finding_text = f"{finding.title} {finding.description}".lower()
        for strategy in STRATEGIES:
            if strategy.finding_type in finding_text:
                return strategy
        return None
