"""Caido proxy integration — use CaidoGraphQLClient in caido_graphql.py (GraphQL API).

Legacy REST-style helpers were removed in favor of the Caido GraphQL endpoint
documented at https://docs.caido.io/app/concepts/graphql
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Re-export for callers that imported datatypes from this module.
from saber.tools.caido_dispatch import CAIDO_TOOL_NAMES, is_caido_tool, run_caido_tool
from saber.tools.caido_graphql import CaidoGraphQLClient

__all__ = [
    "HttpRequest",
    "HttpResponse",
    "CaidoGraphQLClient",
    "CAIDO_TOOL_NAMES",
    "is_caido_tool",
    "run_caido_tool",
]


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
