"""Smoke tests for vendored AIRecon data, prompts, and community skills."""

from __future__ import annotations

import json

import pytest

from saber.config import SaberConfig
from saber.knowledge.store import KnowledgeStore
from saber.prompts.catalog import PromptCatalog
from saber.skills.md_loader import load_markdown_skill
from saber.skills.registry import COMMUNITY_AIRECON_DIR, SkillRegistry
from saber.tools.toolkit import ToolRegistry


def test_vendor_json_parse() -> None:
    store = KnowledgeStore(enabled=True)
    names = store.list_json_names()
    assert len(names) >= 10
    for name in (
        "file_extensions.json",
        "tools_meta.json",
        "skills.json",
        "verification_patterns.json",
        "waf_signatures.json",
    ):
        assert name in names
        raw = store.get_raw(name)
        assert raw is not None
        json.dumps(raw)


def test_skills_keyword_map() -> None:
    store = KnowledgeStore(enabled=True)
    m = store.skills_keyword_map()
    assert "xss" in m or "sqli" in m


def test_prompt_catalog_system_saber() -> None:
    cat = PromptCatalog(SaberConfig())
    txt = cat.system_saber()
    assert "SABER" in txt
    assert len(cat.load("phases/recon.txt")) > 100


def test_tool_registry_merge_meta() -> None:
    store = KnowledgeStore(enabled=True)
    reg = ToolRegistry()
    n = reg.merge_from_tools_meta(store)
    assert n > 0
    assert reg.get("wafw00f") is not None or reg.get("subfinder") is not None


@pytest.mark.skipif(not COMMUNITY_AIRECON_DIR.is_dir(), reason="community skills not vendored")
def test_skill_registry_community() -> None:
    r = SkillRegistry()
    store = KnowledgeStore(enabled=True)
    r.load_community_airecon(store)
    assert r.count > 0
    found = r.search("subdomain enumeration")
    assert len(found) >= 1
    # Markdown playbooks omit YAML phase; empty phase must match any pipeline phase.
    recon = r.find_by_phase("RECON")
    assert len(recon) == r.count


@pytest.mark.skipif(
    not any(COMMUNITY_AIRECON_DIR.glob("**/*.md")),
    reason="no markdown skills",
)
def test_md_loader_one() -> None:
    md = next(COMMUNITY_AIRECON_DIR.rglob("*.md"))
    s = load_markdown_skill(md, base=COMMUNITY_AIRECON_DIR)
    assert s.name.startswith("md_")
    assert len(s.thinking_hints) > 20
