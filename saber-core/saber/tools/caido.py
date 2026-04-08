"""CaidoClient — Caido proxy REST API integration with graceful degradation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx
import structlog

from saber.config import SaberConfig
from saber.session import Finding, Scope

logger = structlog.get_logger()


@dataclass
class HttpRequest:
    id: str = ""
    method: str = ""
    url: str = ""
    host: str = ""
    path: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""


@dataclass
class HttpResponse:
    status_code: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    length: int = 0


class CaidoClient:
    """REST API client for the Caido proxy (runs as Docker container)."""

    def __init__(self, config: SaberConfig) -> None:
        self.base_url = config.caido.url
        self.api_url = config.caido.api_url
        self._available: bool | None = None

    async def _check_available(self) -> bool:
        if self._available is not None:
            return self._available
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(f"{self.api_url}/api/health")
                self._available = resp.status_code == 200
        except Exception:
            self._available = False
            logger.info("caido_unavailable")
        return self._available

    async def _get(self, path: str, params: dict | None = None) -> dict[str, Any]:
        if not await self._check_available():
            return {}
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(f"{self.api_url}{path}", params=params)
            resp.raise_for_status()
            return resp.json()

    async def _post(self, path: str, data: dict | None = None) -> dict[str, Any]:
        if not await self._check_available():
            return {}
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(f"{self.api_url}{path}", json=data)
            resp.raise_for_status()
            return resp.json()

    async def list_requests(self, filter_str: str | None = None) -> list[HttpRequest]:
        params = {}
        if filter_str:
            params["filter"] = filter_str
        data = await self._get("/api/requests", params=params)
        requests: list[HttpRequest] = []
        for item in data.get("items", []):
            requests.append(HttpRequest(
                id=item.get("id", ""),
                method=item.get("method", ""),
                url=item.get("url", ""),
                host=item.get("host", ""),
                path=item.get("path", ""),
                headers=item.get("headers", {}),
                body=item.get("body", ""),
            ))
        return requests

    async def replay(
        self, request_id: str, modifications: dict[str, Any] | None = None
    ) -> HttpResponse:
        data = await self._post(f"/api/requests/{request_id}/replay", modifications or {})
        return HttpResponse(
            status_code=data.get("status_code", 0),
            headers=data.get("headers", {}),
            body=data.get("body", ""),
            length=data.get("length", 0),
        )

    async def automate(
        self,
        request_id: str,
        payload_list: list[str],
        marker: str = "\u00a7FUZZ\u00a7",
    ) -> list[HttpResponse]:
        data = await self._post(f"/api/requests/{request_id}/automate", {
            "payloads": payload_list,
            "marker": marker,
        })
        responses: list[HttpResponse] = []
        for item in data.get("results", []):
            responses.append(HttpResponse(
                status_code=item.get("status_code", 0),
                headers=item.get("headers", {}),
                body=item.get("body", ""),
                length=item.get("length", 0),
            ))
        return responses

    async def add_finding(self, finding: Finding) -> str:
        data = await self._post("/api/findings", {
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity,
            "url": finding.url,
        })
        return data.get("id", "")

    async def get_scope(self) -> Scope:
        data = await self._get("/api/scope")
        return Scope(
            in_scope=data.get("in_scope", []),
            out_of_scope=data.get("out_of_scope", []),
        )

    async def set_scope(self, scope: Scope) -> None:
        await self._post("/api/scope", {
            "in_scope": scope.in_scope,
            "out_of_scope": scope.out_of_scope,
        })

    async def export_project(self, path: str) -> None:
        await self._post("/api/project/export", {"path": path})

    async def intercept(self, enabled: bool) -> None:
        await self._post("/api/intercept", {"enabled": enabled})

    @property
    def available(self) -> bool:
        return self._available is True
