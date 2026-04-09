"""False-positive filtering and finding extraction (airecon: inference / reporting slice)."""

from __future__ import annotations

import json

import structlog

from saber.agent.decision import Decision
from saber.agent.models_loop import IterationResult
from saber.ai.base import Message
from saber.session import Finding

logger = structlog.get_logger()


class _LoopFindingsMixin:
    async def _analyze_and_extract_findings(
        self, result: IterationResult, decision: Decision
    ) -> None:
        fp_context = {
            "target": self.session.target,
            "phase": self.session.current_phase.value,
            "mode": self.session.mode,
            "iteration": str(result.iteration),
        }

        if self.fp_engine:
            fp_result = await self.fp_engine.analyze(
                result.tool or "unknown", result.output, fp_context
            )
            if fp_result.is_fp and fp_result.confidence >= self.config.agent.fp_threshold:
                self._emit(f"[FP] Filtered: {fp_result.reason} (conf={fp_result.confidence:.2f})")
                result.fp_filtered = True
                return

        extracted = await self._extract_findings(
            result.tool or "unknown", result.output
        )
        for finding in extracted:
            if self.fp_engine and self.fp_engine.is_duplicate(finding, self.session.findings):
                logger.debug("finding_duplicate", title=finding.title[:80])
                continue
            result.findings.append(finding)
            self._emit(f"[FINDING] [{finding.severity.upper()}] {finding.title}")
            self.pipeline.update_metrics(vulnerabilities=1)
            self.target_memory.record_vulnerability(
                self.session.target,
                {"title": finding.title, "severity": finding.severity, "url": finding.url},
            )

    async def _extract_findings(self, tool: str, output: str) -> list[Finding]:
        if len(output.strip()) < 50:
            return []

        prompt = (
            f"Tool: {tool}\nOutput (truncated):\n{output[:3000]}\n\n"
            "Extract any security findings from this output. "
            "If there are NO findings, respond with an empty JSON array [].\n"
            "Otherwise respond with a JSON array of objects:\n"
            '[{"title": "...", "severity": "critical|high|medium|low|info", '
            '"description": "...", "evidence": "...", "url": "..."}]'
        )
        try:
            response = await self.router.generate([Message(role="user", content=prompt)])
            parsed = json.loads(response.content)
            if not isinstance(parsed, list):
                return []
            findings: list[Finding] = []
            for raw in parsed[:10]:
                if not isinstance(raw, dict) or not raw.get("title"):
                    continue
                findings.append(Finding(
                    title=str(raw.get("title", "")),
                    severity=str(raw.get("severity", "info")).lower(),
                    description=str(raw.get("description", "")),
                    evidence=str(raw.get("evidence", "")),
                    url=str(raw.get("url", "")),
                    tool=tool,
                    phase=self.session.current_phase.value,
                ))
            return findings
        except Exception as exc:
            logger.debug("finding_extraction_failed", error=str(exc))
            return []

    def _is_step_failure(self, output: str) -> bool:
        if not output:
            return True
        fail_markers = [
            "command failed", "command not found", "permission denied",
            "no such file", "connection refused", "[BLOCKED]",
            "timed out", "[DEDUP]", "[BUDGET]",
        ]
        out_lower = output.lower()
        return any(m in out_lower for m in fail_markers)
