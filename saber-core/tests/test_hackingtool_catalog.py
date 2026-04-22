from __future__ import annotations

from saber.tools.hackingtool_catalog import list_catalog_tools, load_catalog
from saber.tools.toolkit import ToolRegistry


def test_hackingtool_catalog_is_vendored() -> None:
    data = load_catalog()
    assert isinstance(data, dict)
    assert int(data.get("tool_count", 0)) >= 50

    tools = list_catalog_tools()
    assert len(tools) >= 50
    assert any(str(t.get("name", "")) == "subfinder" for t in tools)


def test_tool_registry_merges_hackingtool_catalog() -> None:
    reg = ToolRegistry()
    before = reg.count
    added = reg.merge_from_hackingtool_catalog()

    assert added > 0
    assert reg.count >= before

    # A representative metadata-only entry from hackingtool.
    maigret = reg.get("maigret")
    assert maigret is not None
    assert maigret.source in {"hackingtool", "builtin"}
    assert maigret.command
