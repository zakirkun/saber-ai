"""SearXNGClient — search engine integration with graceful degradation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
import structlog

from saber.config import SaberConfig

logger = structlog.get_logger()


@dataclass
class SearchResult:
    title: str = ""
    url: str = ""
    content: str = ""
    engine: str = ""


class SearXNGClient:
    """Client for the self-hosted SearXNG search engine instance."""

    def __init__(self, config: SaberConfig) -> None:
        self.base_url = config.searxng.url.rstrip("/")
        self._available: bool | None = None

    async def _check_available(self) -> bool:
        if self._available is not None:
            return self._available
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(f"{self.base_url}/healthz")
                self._available = resp.status_code == 200
        except Exception:
            self._available = False
            logger.info("searxng_unavailable")
        return self._available

    async def search(
        self,
        query: str,
        engines: list[str] | None = None,
        num: int = 10,
    ) -> list[SearchResult]:
        if not await self._check_available():
            return []

        params: dict[str, Any] = {
            "q": query,
            "format": "json",
            "pageno": 1,
        }
        if engines:
            params["engines"] = ",".join(engines)

        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.get(f"{self.base_url}/search", params=params)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            logger.warning("searxng_search_failed", error=str(exc))
            return []

        results: list[SearchResult] = []
        for item in data.get("results", [])[:num]:
            results.append(SearchResult(
                title=item.get("title", ""),
                url=item.get("url", ""),
                content=item.get("content", ""),
                engine=item.get("engine", ""),
            ))
        return results

    async def search_exploits(self, cve: str) -> list[SearchResult]:
        return await self.search(
            f"{cve} exploit poc",
            engines=["google", "bing", "duckduckgo"],
            num=10,
        )

    async def search_target_intel(self, domain: str) -> list[SearchResult]:
        return await self.search(
            f'"{domain}" site:github.com OR site:pastebin.com OR inurl:"{domain}"',
            num=15,
        )

    async def search_wordlists(self, technology: str) -> list[SearchResult]:
        return await self.search(
            f"{technology} wordlist fuzzing security testing",
            num=5,
        )

    @property
    def available(self) -> bool:
        return self._available is True
