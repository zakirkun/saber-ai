"""FalsePositiveEngine — output analysis with pattern matching + AI reasoning."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import structlog

from saber.ai.base import Message
from saber.ai.router import AIRouter
from saber.config import SaberConfig
from saber.fp_check.patterns import KNOWN_FP_PATTERNS, FPPattern
from saber.knowledge.store import KnowledgeStore
from saber.prompts.catalog import build_fp_system_addon
from saber.session import Finding

logger = structlog.get_logger()


@dataclass
class FPResult:
    is_fp: bool = False
    confidence: float = 0.0
    reason: str = ""
    suggested_action: str = ""


@dataclass
class VerificationResult:
    verified: bool = False
    method: str = ""
    details: str = ""


class FalsePositiveEngine:
    """Analyzes tool output and findings to detect false positives.

    Detection methods:
    1. Pattern matching against known FP signatures
    2. AI reasoning about the output context
    3. Cross-validation via second tool (deferred to verifier)
    4. Deduplication via Jaccard similarity
    """

    def __init__(
        self,
        router: AIRouter,
        fp_threshold: float = 0.7,
        knowledge: KnowledgeStore | None = None,
        config: SaberConfig | None = None,
    ) -> None:
        self.router = router
        self.fp_threshold = fp_threshold
        self._knowledge = knowledge
        self._config = config
        self._vendor_regex: list[re.Pattern[str]] = []
        self._waf_body_regex: list[tuple[re.Pattern[str], str, float]] = []
        if knowledge and knowledge.enabled:
            for s in knowledge.verification_strings():
                try:
                    self._vendor_regex.append(re.compile(s, re.I | re.DOTALL))
                except re.error:
                    continue
            for pat, waf, conf in knowledge.waf_body_regexes():
                try:
                    self._waf_body_regex.append((re.compile(pat, re.I | re.DOTALL), waf, conf))
                except re.error:
                    continue

    def _waf_body_check(self, output: str) -> FPResult | None:
        for pat, waf, conf in self._waf_body_regex:
            if pat.search(output):
                c = min(0.9, max(conf, self.fp_threshold))
                return FPResult(
                    is_fp=True,
                    confidence=c,
                    reason=f"Response matches WAF body signature ({waf})",
                    suggested_action="apply_evasion",
                )
        return None

    def _vendor_regex_check(self, output: str) -> FPResult | None:
        for pat in self._vendor_regex:
            if pat.search(output):
                return FPResult(
                    is_fp=True,
                    confidence=min(0.82, self.fp_threshold + 0.05),
                    reason="Matched verification_patterns (vendored)",
                    suggested_action="verify",
                )
        return None

    async def analyze(
        self, tool_name: str, output: str, context: dict[str, Any] | None = None
    ) -> FPResult:
        if self._vendor_regex:
            vr = self._vendor_regex_check(output)
            if vr and vr.confidence >= self.fp_threshold:
                return vr

        if self._waf_body_regex:
            wr = self._waf_body_check(output)
            if wr and wr.confidence >= self.fp_threshold:
                return wr

        pattern_result = self._pattern_check(tool_name, output)
        if pattern_result.confidence >= self.fp_threshold:
            logger.info("fp_pattern_match", tool=tool_name, reason=pattern_result.reason)
            return pattern_result

        if pattern_result.confidence >= 0.3:
            ai_result = await self._ai_check(tool_name, output, context)
            combined_conf = (pattern_result.confidence + ai_result.confidence) / 2
            return FPResult(
                is_fp=combined_conf >= self.fp_threshold,
                confidence=combined_conf,
                reason=f"Pattern: {pattern_result.reason} | AI: {ai_result.reason}",
                suggested_action=ai_result.suggested_action or pattern_result.suggested_action,
            )

        return await self._ai_check(tool_name, output, context)

    def _pattern_check(self, tool_name: str, output: str) -> FPResult:
        output_lower = output.lower()
        best_match: FPPattern | None = None
        best_confidence = 0.0

        for pattern in KNOWN_FP_PATTERNS:
            if pattern.tool and pattern.tool != tool_name:
                continue
            if pattern.pattern.lower() in output_lower:
                if pattern.confidence > best_confidence:
                    best_match = pattern
                    best_confidence = pattern.confidence

        if best_match:
            return FPResult(
                is_fp=best_confidence >= self.fp_threshold,
                confidence=best_confidence,
                reason=best_match.description,
                suggested_action=best_match.action,
            )

        return FPResult(confidence=0.0)

    async def _ai_check(
        self, tool_name: str, output: str, context: dict[str, Any] | None = None
    ) -> FPResult:
        ctx_str = ""
        if context:
            ctx_str = "\n".join(f"- {k}: {v}" for k, v in context.items() if v)

        prompt = (
            f"Tool: {tool_name}\n"
            f"Output (truncated):\n{output[:2000]}\n\n"
            f"{f'Context:{chr(10)}{ctx_str}' if ctx_str else ''}\n\n"
            "Is this output a real security finding or likely a false positive?\n"
            "Reason step-by-step. Then respond with JSON:\n"
            '{"is_fp": bool, "confidence": 0.0-1.0, "reason": "...", "action": "..."}'
        )

        if self._config:
            sys_txt = build_fp_system_addon(self._config, self._knowledge)
            response = await self.router.generate(
                [Message(role="system", content=sys_txt), Message(role="user", content=prompt)]
            )
        else:
            response = await self.router.generate([Message(role="user", content=prompt)])

        import json
        try:
            parsed = json.loads(response.content)
            return FPResult(
                is_fp=parsed.get("is_fp", False),
                confidence=parsed.get("confidence", 0.5),
                reason=parsed.get("reason", ""),
                suggested_action=parsed.get("action", ""),
            )
        except (json.JSONDecodeError, TypeError):
            is_fp = "false positive" in response.content.lower()
            return FPResult(
                is_fp=is_fp,
                confidence=0.5,
                reason=response.content[:200],
            )

    async def check_finding(self, finding: Finding, context: dict[str, Any] | None = None) -> FPResult:
        text = f"{finding.title}\n{finding.description}\n{finding.evidence}"
        return await self.analyze(finding.tool, text, context)

    def is_duplicate(self, finding: Finding, existing: list[Finding], threshold: float = 0.75) -> bool:
        for ex in existing:
            sim = self._jaccard(
                f"{finding.title} {finding.description}",
                f"{ex.title} {ex.description}",
            )
            if sim >= threshold:
                return True
        return False

    @staticmethod
    def _jaccard(a: str, b: str) -> float:
        sa = set(a.lower().split())
        sb = set(b.lower().split())
        if not sa or not sb:
            return 0.0
        return len(sa & sb) / len(sa | sb)
