# Dispatcher for caido_* tools — uses CaidoGraphQLClient (airecon-promax derived auth/gql).

from __future__ import annotations

import json
from typing import Any

import structlog

from saber.config import SaberConfig
from saber.tools.caido_graphql import CaidoGraphQLClient

logger = structlog.get_logger()

# Tools exposed to the agent (names match saber/vendor/airecon_promax/data/tools.json).
CAIDO_TOOL_NAMES = frozenset(
    {
        "caido_list_requests",
        "caido_send_request",
        "caido_automate",
        "caido_get_findings",
        "caido_intercept",
        "caido_sitemap",
        "caido_set_scope",
    }
)


def is_caido_tool(tool_name: str) -> bool:
    return (tool_name or "").strip() in CAIDO_TOOL_NAMES or (tool_name or "").startswith(
        "caido_"
    )


def _fmt(data: Any) -> str:
    try:
        return json.dumps(data, indent=2, ensure_ascii=False, default=str)[:48_000]
    except Exception:
        return str(data)[:48_000]


async def run_caido_tool(
    config: SaberConfig,
    client: CaidoGraphQLClient,
    tool_name: str,
    params: dict[str, Any],
) -> str:
    if not config.caido.enabled:
        return "[CAIDO] Disabled in config (set docker.caido.enabled true).\n"

    name = (tool_name or "").strip()
    if not name.startswith("caido_"):
        return f"[CAIDO] Unknown tool: {tool_name}\n"

    try:
        if name == "caido_list_requests":
            return await _caido_list_requests(client, params)
        if name == "caido_send_request":
            return await _caido_send_request(client, params)
        if name == "caido_automate":
            return await _caido_automate(client, params)
        if name == "caido_get_findings":
            return await _caido_get_findings(client, params)
        if name == "caido_intercept":
            return await _caido_intercept(client, params)
        if name == "caido_sitemap":
            return await _caido_sitemap(client, params)
        if name == "caido_set_scope":
            return await _caido_set_scope(client, params)
    except Exception as exc:
        logger.exception("caido_tool_error", tool=name)
        return f"[CAIDO ERROR] {name}: {exc}\n"

    return f"[CAIDO] Unhandled tool: {name}\n"


async def _caido_list_requests(client: CaidoGraphQLClient, p: dict[str, Any]) -> str:
    from saber.tools.caido_graphql import HTTP_REQUESTS_LIST

    filt = str(p.get("filter") or "").strip()
    if not filt:
        return "[CAIDO] caido_list_requests requires non-empty 'filter' (HTTPQL).\n"
    limit = int(p.get("limit") or 50)
    limit = max(1, min(limit, 200))
    data = await client.gql(HTTP_REQUESTS_LIST, {"filter": filt, "first": limit})
    if data.get("errors") and not data.get("data"):
        return (
            "[CAIDO] GraphQL error (httpRequests query may differ by Caido version):\n"
            + _fmt(data)
            + "\n"
        )
    return "[CAIDO] httpRequests:\n" + _fmt(data) + "\n"


async def _caido_send_request(client: CaidoGraphQLClient, p: dict[str, Any]) -> str:
    host = str(p.get("host") or "").strip()
    if not host:
        return "[CAIDO] caido_send_request requires 'host'.\n"
    port = int(p.get("port") or (443 if p.get("is_tls", True) else 80))
    is_tls = bool(p.get("is_tls", True))
    raw_http = (p.get("raw_http") or "").strip()
    request_id = str(p.get("request_id") or "").strip()

    if not raw_http and request_id:
        raw_b64 = await client.fetch_http_request_raw(request_id)
        if raw_b64:
            import base64

            try:
                raw_http = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
            except Exception:
                raw_http = ""
        if not raw_http:
            return (
                "[CAIDO] Could not resolve raw HTTP for request_id="
                f"{request_id!r}. Try raw_http, or verify GraphQL httpRequest {{ raw }}.\n"
            )

    if not raw_http:
        return "[CAIDO] Provide raw_http or a resolvable request_id.\n"

    out = await client.replay_raw_http(raw_http, host=host, port=port, is_tls=is_tls)
    return "[CAIDO] replay result:\n" + _fmt(out) + "\n"


async def _caido_automate(client: CaidoGraphQLClient, p: dict[str, Any]) -> str:
    raw_http = (p.get("raw_http") or "").strip()
    host = str(p.get("host") or "").strip()
    payloads = p.get("payloads")
    if not raw_http or not host:
        return "[CAIDO] caido_automate requires raw_http, host, payloads[].\n"
    if not isinstance(payloads, list) or not payloads:
        return "[CAIDO] caido_automate: payloads must be a non-empty list.\n"

    port = int(p.get("port") or 443)
    is_tls = bool(p.get("is_tls", True))
    results: list[dict[str, Any]] = []
    for i, payload in enumerate(payloads[:100]):
        replaced = raw_http.replace("§FUZZ§", str(payload))
        r = await client.replay_raw_http(replaced, host=host, port=port, is_tls=is_tls)
        results.append({"index": i, "payload_preview": str(payload)[:120], "result": r})
    return "[CAIDO] automate (sequential §FUZZ§):\n" + _fmt(results) + "\n"


async def _caido_get_findings(client: CaidoGraphQLClient, p: dict[str, Any]) -> str:
    limit = int(p.get("limit") or 50)
    q = """query SaberFindings($first: Int!) {
      findings(first: $first) {
        edges {
          node {
            id
            title
            description
            createdAt
          }
        }
      }
    }"""
    data = await client.gql(q, {"first": max(1, min(limit, 200))})
    return "[CAIDO] findings:\n" + _fmt(data) + "\n"


async def _caido_intercept(client: CaidoGraphQLClient, p: dict[str, Any]) -> str:
    action = str(p.get("action") or "status").strip().lower()
    return (
        "[CAIDO] intercept control is schema-specific; "
        f"requested action={action!r}. "
        "Use Caido UI or extend GraphQL mutations for your Caido version.\n"
        "Parameters echoed: "
        + _fmt({k: v for k, v in p.items() if k != "reasoning"})
        + "\n"
    )


async def _caido_sitemap(client: CaidoGraphQLClient, p: dict[str, Any]) -> str:
    parent_id = p.get("parent_id")
    q = """query SaberSitemap($parent: ID) {
      sitemapNodes(parentId: $parent) {
        id
        label
        kind
      }
    }"""
    variables: dict[str, Any] = {}
    if parent_id:
        variables["parent"] = str(parent_id)
    data = await client.gql(q, variables if variables else None)
    return "[CAIDO] sitemap:\n" + _fmt(data) + "\n"


async def _caido_set_scope(client: CaidoGraphQLClient, p: dict[str, Any]) -> str:
    allow = p.get("allowlist") or []
    deny = p.get("denylist") or []
    if not isinstance(allow, list):
        allow = []
    if not isinstance(deny, list):
        deny = []
    m = """mutation SaberSetScope($input: SetScopeInput!) {
      setScope(input: $input) {
        ok
      }
    }"""
    data = await client.gql(
        m,
        {
            "input": {
                "allowlist": [str(x) for x in allow],
                "denylist": [str(x) for x in deny],
            }
        },
    )
    return "[CAIDO] setScope:\n" + _fmt(data) + "\n"
