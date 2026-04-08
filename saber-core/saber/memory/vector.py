"""Vector memory — ChromaDB-backed semantic search."""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from saber.config import SaberConfig

logger = structlog.get_logger()


class VectorMemory:
    """Semantic search over findings, skill outputs, and report summaries via ChromaDB."""

    def __init__(self, config: SaberConfig) -> None:
        self._chroma_url = config.chromadb.url
        self._client: Any = None
        self._collection: Any = None

    async def initialize(self, collection_name: str = "saber_memory") -> None:
        try:
            import chromadb

            self._client = chromadb.HttpClient(host=self._parse_host(), port=self._parse_port())
            self._collection = self._client.get_or_create_collection(
                name=collection_name,
                metadata={"hnsw:space": "cosine"},
            )
            logger.info("chromadb_connected", collection=collection_name)
        except Exception as exc:
            logger.warning("chromadb_unavailable", error=str(exc))
            self._client = None
            self._collection = None

    def _parse_host(self) -> str:
        url = self._chroma_url.replace("http://", "").replace("https://", "")
        return url.split(":")[0]

    def _parse_port(self) -> int:
        url = self._chroma_url.replace("http://", "").replace("https://", "")
        parts = url.split(":")
        return int(parts[1]) if len(parts) > 1 else 8000

    @property
    def available(self) -> bool:
        return self._collection is not None

    async def store(
        self,
        text: str,
        metadata: dict[str, Any] | None = None,
        doc_id: str | None = None,
    ) -> str:
        if not self.available:
            return ""
        doc_id = doc_id or uuid.uuid4().hex
        self._collection.add(
            documents=[text],
            metadatas=[metadata or {}],
            ids=[doc_id],
        )
        return doc_id

    async def recall(
        self, query: str, top_k: int = 5, where: dict | None = None
    ) -> list[dict[str, Any]]:
        if not self.available:
            return []
        kwargs: dict[str, Any] = {"query_texts": [query], "n_results": top_k}
        if where:
            kwargs["where"] = where

        results = self._collection.query(**kwargs)

        items: list[dict[str, Any]] = []
        if results and results["documents"]:
            for i, doc in enumerate(results["documents"][0]):
                item: dict[str, Any] = {"text": doc, "distance": 0.0}
                if results.get("distances"):
                    item["distance"] = results["distances"][0][i]
                if results.get("metadatas"):
                    item["metadata"] = results["metadatas"][0][i]
                if results.get("ids"):
                    item["id"] = results["ids"][0][i]
                items.append(item)
        return items

    async def delete(self, doc_id: str) -> None:
        if not self.available:
            return
        self._collection.delete(ids=[doc_id])

    async def count(self) -> int:
        if not self.available:
            return 0
        return self._collection.count()
