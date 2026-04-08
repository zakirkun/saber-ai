"""MemoryStore — unified facade over the three-tier memory system."""

from __future__ import annotations

from typing import Any

import structlog

from saber.config import SaberConfig
from saber.memory.long_term import LongTermMemory
from saber.memory.short_term import ShortTermMemory
from saber.memory.vector import VectorMemory

logger = structlog.get_logger()


class MemoryStore:
    """Unified access to short-term, long-term, and vector memory."""

    def __init__(self, config: SaberConfig) -> None:
        self.short_term = ShortTermMemory(max_tokens=24_000)
        self.long_term = LongTermMemory()
        self.vector = VectorMemory(config)
        self._session_id: str = ""

    async def initialize(self, session_id: str) -> None:
        self._session_id = session_id
        await self.long_term.initialize()
        await self.vector.initialize(collection_name=f"saber_{session_id}")

    async def close(self) -> None:
        await self.long_term.close()

    def add_context(self, role: str, content: str, metadata: dict[str, Any] | None = None) -> None:
        self.short_term.add(role, content, metadata)

    async def store_finding(self, finding: dict[str, Any]) -> None:
        await self.long_term.store_finding(self._session_id, finding)
        text = f"{finding.get('title', '')}: {finding.get('description', '')}"
        await self.vector.store(
            text,
            metadata={"type": "finding", "severity": finding.get("severity", "info")},
            doc_id=finding.get("id"),
        )
        logger.info("finding_stored", finding_id=finding.get("id"), title=finding.get("title"))

    async def store_credential(self, target: str, **kwargs: Any) -> None:
        await self.long_term.store_credential(self._session_id, target, **kwargs)

    async def store_tech(self, target: str, technology: str, **kwargs: Any) -> None:
        await self.long_term.store_tech(self._session_id, target, technology, **kwargs)

    async def log_event(self, event_type: str, data: Any = None) -> None:
        await self.long_term.log_event(self._session_id, event_type, data)

    async def recall(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        return await self.vector.recall(query, top_k=top_k)

    async def search_findings(self, query: str) -> list[dict[str, Any]]:
        return await self.long_term.search_findings(query)

    def get_context(self, last_n: int | None = None) -> list[dict[str, str]]:
        return self.short_term.get_context(last_n)

    async def compress_if_needed(self, summarize_fn) -> str | None:
        if self.short_term.needs_compression():
            summary = await self.short_term.compress(summarize_fn)
            await self.vector.store(
                summary,
                metadata={"type": "context_summary"},
            )
            return summary
        return None
