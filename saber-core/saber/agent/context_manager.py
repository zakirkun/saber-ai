"""ContextManager — progressive context compression and adaptive tool result capping."""

from __future__ import annotations

from typing import Any, Callable, Awaitable

import structlog

from saber.agent.memory import MemoryStore
from saber.memory.short_term import MemoryEntry
from saber.session import Session

logger = structlog.get_logger()


class ContextManager:
    """Manages context budget with progressive compression.

    5-step compression strategy (from cheapest to most expensive):
    1. Drop stale tool results (replace with placeholder)
    2. Strip thinking from non-latest assistant entries
    3. Compress old tool outputs (head + tail truncation)
    4. LLM-powered summarization of oldest entries
    5. Emergency truncation (keep only recent + summary)
    """

    def __init__(self, memory: MemoryStore, max_tokens: int = 24_000) -> None:
        self._memory = memory
        self._max_tokens = max_tokens
        self._protected_content: list[str] = []

    @property
    def _entries(self) -> list[MemoryEntry]:
        return self._memory.short_term.entries

    @property
    def _token_count(self) -> int:
        return self._memory.short_term.token_count

    def _usage_ratio(self) -> float:
        return self._token_count / max(self._max_tokens, 1)

    def cap_tool_result(self, content: str) -> str:
        """Return pentest tool output verbatim (no head/tail truncation)."""
        return content

    def protect_content(self, text: str) -> None:
        """Mark content as protected — will survive compression."""
        self._protected_content.append(text)

    def build_critical_findings_context(self, session: Session) -> str:
        """Build a protected summary of all critical findings."""
        if not session.findings:
            return ""

        lines = [
            "[CRITICAL FINDINGS — PROTECTED CONTEXT]",
            f"Target: {session.target}",
            f"Phase: {session.current_phase.value}",
            f"Total findings: {len(session.findings)}",
            "",
        ]

        by_severity: dict[str, list[Any]] = {}
        for f in session.findings:
            sev = f.severity.upper()
            by_severity.setdefault(sev, []).append(f)

        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            findings = by_severity.get(sev, [])
            if findings:
                lines.append(f"## {sev} ({len(findings)})")
                for f in findings[:10]:
                    lines.append(f"  - {f.title}: {f.description}")
                    if f.evidence:
                        lines.append(f"    Evidence: {f.evidence}")
                if len(findings) > 10:
                    lines.append(f"  ... and {len(findings) - 10} more")
                lines.append("")

        text = "\n".join(lines)
        self.protect_content(text)
        return text

    def inject_exploit_context(self, session: Session) -> str:
        """Build exploit phase context with confirmed vulns and injection points."""
        if not session.findings:
            return ""

        exploitable = [f for f in session.findings if f.severity.upper() in ("CRITICAL", "HIGH", "MEDIUM")]
        if not exploitable:
            return ""

        lines = [
            "[EXPLOIT PHASE — CONFIRMED ATTACK SURFACE]",
            "Exploit each item below. Do NOT re-discover — go straight to exploitation.\n",
            "## Confirmed Vulnerabilities:",
        ]
        for i, v in enumerate(exploitable[:25], 1):
            lines.append(f"  {i}. [{v.severity.upper()}] {v.title} — {v.url or 'N/A'}")

        lines.append(
            "\nPriority order: CRITICAL > HIGH > MEDIUM. "
            "Confirm each exploit with proof-of-concept."
        )

        text = "\n".join(lines)
        self.protect_content(text)
        return text

    async def enforce_budget(
        self,
        summarize_fn: Callable[[str], Awaitable[str]] | None = None,
    ) -> int:
        """Progressive compression. Returns chars freed."""
        if self._usage_ratio() < 0.80:
            return 0

        total_freed = 0

        total_freed += self._step1_drop_stale_results()

        if self._usage_ratio() < 0.75:
            return total_freed

        total_freed += self._step2_strip_thinking()

        if self._usage_ratio() < 0.70:
            return total_freed

        total_freed += self._step3_compress_old_outputs()

        if self._usage_ratio() < 0.65:
            return total_freed

        if summarize_fn and self._usage_ratio() >= 0.65:
            total_freed += await self._step4_llm_summarize(summarize_fn)

        if self._usage_ratio() >= 0.90:
            total_freed += self._step5_emergency_truncation()

        logger.info("context_budget_enforced", freed=total_freed, ratio=f"{self._usage_ratio():.1%}")
        return total_freed

    def _step1_drop_stale_results(self) -> int:
        """Preserve full tool outputs; do not truncate stale entries."""
        return 0

    def _step2_strip_thinking(self) -> int:
        """Preserve thinking content; do not truncate."""
        return 0

    def _step3_compress_old_outputs(self) -> int:
        """Preserve full tool outputs; do not head/tail compress."""
        return 0

    async def _step4_llm_summarize(
        self, summarize_fn: Callable[[str], Awaitable[str]]
    ) -> int:
        """Summarize the oldest half of entries using LLM."""
        entries = self._entries
        if len(entries) <= 4:
            return 0

        split = len(entries) // 2
        old_entries = entries[:split]
        old_text = "\n".join(f"[{e.role}] {e.content}" for e in old_entries)
        old_tokens = sum(e.token_estimate for e in old_entries)

        try:
            summary = await summarize_fn(old_text)
        except Exception as exc:
            logger.warning("step4_summarize_failed", error=str(exc))
            return 0

        summary_entry = MemoryEntry(
            role="system",
            content=f"[CONTEXT SUMMARY]\n{summary}",
            metadata={"type": "summary", "compressed_count": len(old_entries)},
            token_estimate=len(summary) // 3,
        )

        for text in self._protected_content:
            summary_entry.content += f"\n\n{text}"
            summary_entry.token_estimate += len(text) // 3

        self._memory.short_term.entries = [summary_entry] + entries[split:]
        new_tokens = sum(e.token_estimate for e in self._memory.short_term.entries)
        self._memory.short_term._total_tokens = new_tokens

        freed = old_tokens - summary_entry.token_estimate
        logger.info("step4_llm_summarized", old_entries=len(old_entries), freed=freed)
        return max(0, freed)

    def _step5_emergency_truncation(self) -> int:
        """Keep only the most recent entries + protected content."""
        entries = self._entries
        if len(entries) <= 3:
            return 0

        keep = entries[-3:]
        old_tokens = self._token_count

        emergency_text = "[EMERGENCY CONTEXT TRUNCATION]\nPrevious context was too large and has been truncated.\n"
        for text in self._protected_content:
            emergency_text += f"\n{text}"

        emergency_entry = MemoryEntry(
            role="system",
            content=emergency_text,
            metadata={"type": "emergency_truncation"},
            token_estimate=len(emergency_text) // 3,
        )

        self._memory.short_term.entries = [emergency_entry] + keep
        new_tokens = sum(e.token_estimate for e in self._memory.short_term.entries)
        self._memory.short_term._total_tokens = new_tokens

        freed = old_tokens - new_tokens
        logger.warning("step5_emergency_truncation", freed=freed, kept=len(keep))
        return max(0, freed)

    def compact_phase_context(self, from_phase: str) -> int:
        """Phase transitions do not truncate stored tool output."""
        return 0
