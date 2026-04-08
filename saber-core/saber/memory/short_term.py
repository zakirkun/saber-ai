"""Short-term memory — rolling context window in RAM with LLM summarization."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class MemoryEntry:
    role: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)
    token_estimate: int = 0


class ShortTermMemory:
    """In-memory rolling context window.

    When approaching the token limit, older entries are summarized by the
    provided summarization callback and replaced with a single summary entry.
    """

    def __init__(self, max_tokens: int = 24_000) -> None:
        self.max_tokens = max_tokens
        self.entries: list[MemoryEntry] = []
        self._total_tokens = 0

    @staticmethod
    def _estimate_tokens(text: str) -> int:
        return len(text) // 3

    def add(self, role: str, content: str, metadata: dict[str, Any] | None = None) -> None:
        tokens = self._estimate_tokens(content)
        entry = MemoryEntry(
            role=role,
            content=content,
            metadata=metadata or {},
            token_estimate=tokens,
        )
        self.entries.append(entry)
        self._total_tokens += tokens

    def needs_compression(self) -> bool:
        return self._total_tokens > self.max_tokens * 0.85

    async def compress(self, summarize_fn) -> str:
        """Compress older entries using the provided async summarization function.

        summarize_fn: async (text: str) -> str
        Returns the generated summary.
        """
        if len(self.entries) <= 2:
            return ""

        split = len(self.entries) // 2
        old_entries = self.entries[:split]
        old_text = "\n".join(f"[{e.role}] {e.content}" for e in old_entries)

        summary = await summarize_fn(old_text)

        summary_entry = MemoryEntry(
            role="system",
            content=f"[CONTEXT SUMMARY] {summary}",
            metadata={"type": "summary", "compressed_count": len(old_entries)},
            token_estimate=self._estimate_tokens(summary),
        )

        self.entries = [summary_entry] + self.entries[split:]
        self._total_tokens = sum(e.token_estimate for e in self.entries)
        return summary

    def get_context(self, last_n: int | None = None) -> list[dict[str, str]]:
        entries = self.entries if last_n is None else self.entries[-last_n:]
        return [{"role": e.role, "content": e.content} for e in entries]

    def get_full_text(self) -> str:
        return "\n".join(f"[{e.role}] {e.content}" for e in self.entries)

    @property
    def token_count(self) -> int:
        return self._total_tokens

    def clear(self) -> None:
        self.entries.clear()
        self._total_tokens = 0
