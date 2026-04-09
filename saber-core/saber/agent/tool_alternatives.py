"""Suggest alternative CLI tools from vendored airecon tools_meta (airecon-promax pattern)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_PHASE_TO_GROUP = {
    "RECON": "reconnaissance",
    "ANALYZE": "vulnerability_scanning",
    "EXPLOIT": "exploitation",
    "REPORT": "reconnaissance",
    "COMPLETE": "reconnaissance",
}


@lru_cache(maxsize=1)
def _load_tools_meta() -> dict:
    path = (
        Path(__file__).resolve().parent.parent
        / "vendor"
        / "airecon_promax"
        / "data"
        / "tools_meta.json"
    )
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


@lru_cache(maxsize=16)
def _tool_to_subcategory_for_phase(phase: str) -> dict[str, str]:
    """Map lowercase CLI tool name to tools_meta sub-category (e.g. crawling, subdomain_enum)."""
    meta = _load_tools_meta()
    categories = meta.get("categories") or {}
    group = _PHASE_TO_GROUP.get(phase.upper(), "reconnaissance")
    phase_bucket = categories.get(group) or {}
    out: dict[str, str] = {}
    if not isinstance(phase_bucket, dict):
        return out
    for sub, tools in phase_bucket.items():
        if not isinstance(tools, list):
            continue
        sub_l = str(sub).lower()
        for t in tools:
            out[str(t).lower()] = sub_l
    return out


def tool_subcategory(cli_tool: str, phase: str) -> str:
    b = (cli_tool or "").strip().lower().rsplit("/", 1)[-1]
    if not b:
        return "unknown"
    return _tool_to_subcategory_for_phase(phase).get(b, "unknown")


def skill_stratify_bucket(skill: SkillDefinition, phase: str) -> str:
    """Bucket for diversifying top-N (tools_meta when possible, else first tag, else unknown)."""
    if skill.tools:
        return tool_subcategory(skill.tools[0], phase)
    if skill.tags:
        return str(skill.tags[0]).lower()
    return "unknown"


def diversify_ranked_skills(
    ranked: list[SkillDefinition],
    phase: str,
    *,
    limit: int,
    max_per_category: int = 2,
) -> list[SkillDefinition]:
    """Take up to ``limit`` skills, at most ``max_per_category`` per tools_meta bucket / tag bucket."""
    if not ranked:
        return []
    counts: dict[str, int] = {}
    out: list[SkillDefinition] = []
    for s in ranked:
        bucket = skill_stratify_bucket(s, phase)
        if counts.get(bucket, 0) >= max_per_category:
            continue
        counts[bucket] = counts.get(bucket, 0) + 1
        out.append(s)
        if len(out) >= limit:
            return out
    seen = {s.name for s in out}
    for s in ranked:
        if s.name in seen:
            continue
        out.append(s)
        seen.add(s.name)
        if len(out) >= limit:
            break
    return out


def suggest_alternative_cli_tools(failed_cli: str, phase: str, *, limit: int = 8) -> str | None:
    """Return a comma-separated hint of other tools in the same phase bucket as ``failed_cli``."""
    meta = _load_tools_meta()
    categories = meta.get("categories") or {}
    if not isinstance(categories, dict):
        return None

    group = _PHASE_TO_GROUP.get(phase.upper(), "reconnaissance")
    phase_bucket = categories.get(group) or {}
    if not isinstance(phase_bucket, dict):
        return None

    binary = (failed_cli or "").strip().lower().rsplit("/", 1)[-1]
    if not binary:
        return None

    suggestions: list[str] = []

    for _sub, tools in phase_bucket.items():
        if not isinstance(tools, list):
            continue
        lowered = [str(t).lower() for t in tools]
        if binary in lowered:
            for t in tools:
                ts = str(t).lower()
                if ts != binary:
                    suggestions.append(ts)
            break

    if not suggestions and binary not in {"execute", "http_observe", "bash"}:
        for _sub, tools in phase_bucket.items():
            if isinstance(tools, list):
                for t in tools:
                    suggestions.append(str(t).lower())

    seen: set[str] = set()
    unique: list[str] = []
    for s in suggestions:
        if s and s not in seen:
            seen.add(s)
            unique.append(s)
        if len(unique) >= limit:
            break

    if not unique:
        return None
    return ", ".join(unique[:limit])
