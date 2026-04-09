"""Tests for Caido tool dispatch (GraphQL client mocked)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from saber.config import SaberConfig
from saber.tools.caido_dispatch import run_caido_tool
from saber.tools.caido_graphql import CaidoGraphQLClient


@pytest.mark.asyncio
async def test_run_caido_tool_disabled() -> None:
    cfg = SaberConfig()
    cfg.caido.enabled = False
    client = MagicMock(spec=CaidoGraphQLClient)
    out = await run_caido_tool(cfg, client, "caido_list_requests", {"filter": 'req.host.eq:"t.com"'})
    assert "Disabled" in out


@pytest.mark.asyncio
async def test_caido_list_requests_uses_gql() -> None:
    cfg = SaberConfig()
    cfg.caido.enabled = True
    client = MagicMock(spec=CaidoGraphQLClient)
    client.gql = AsyncMock(
        return_value={"data": {"httpRequests": {"edges": [{"node": {"id": "1"}}]}}}
    )
    out = await run_caido_tool(
        cfg,
        client,
        "caido_list_requests",
        {"filter": 'req.host.eq:"example.com"', "limit": 10},
    )
    assert "httpRequests" in out
    assert client.gql.await_count == 1


@pytest.mark.asyncio
async def test_caido_list_requires_filter() -> None:
    cfg = SaberConfig()
    cfg.caido.enabled = True
    client = MagicMock(spec=CaidoGraphQLClient)
    out = await run_caido_tool(cfg, client, "caido_list_requests", {})
    assert "requires" in out.lower()
    client.gql.assert_not_called()
