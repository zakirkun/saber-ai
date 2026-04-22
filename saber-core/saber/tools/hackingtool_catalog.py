"""Load normalized hackingtool metadata from vendored JSON."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

_PACKAGE = "saber.vendor.hackingtool"
_FILE = "tools_catalog.json"


def _fallback_path() -> Path:
    return Path(__file__).resolve().parent.parent / "vendor" / "hackingtool" / _FILE


@lru_cache(maxsize=1)
def load_catalog() -> dict[str, Any]:
    """Return normalized hackingtool catalog, or an empty dict on failure."""
    try:
        text = resources.files(_PACKAGE).joinpath(_FILE).read_text(encoding="utf-8")
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except Exception:
        pass

    try:
        data = json.loads(_fallback_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def list_catalog_tools() -> list[dict[str, Any]]:
    data = load_catalog()
    tools = data.get("tools") if isinstance(data, dict) else None
    if isinstance(tools, list):
        return [t for t in tools if isinstance(t, dict)]
    return []
