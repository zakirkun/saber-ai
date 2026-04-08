"""Lazy-loaded JSON knowledge from vendored airecon-promax data."""

from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any

import structlog

logger = structlog.get_logger()

_PACKAGE = "saber.vendor.airecon_promax"


def _data_traversable():
    root = resources.files(_PACKAGE)
    return root.joinpath("data")


class KnowledgeStore:
    """Loads and caches vendored `data/*.json` files."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self._cache: dict[str, Any] = {}

    def get_raw(self, name: str) -> Any:
        if not self.enabled:
            return None
        if name in self._cache:
            return self._cache[name]
        path = _data_traversable().joinpath(name)
        if not path.is_file():
            logger.warning("knowledge_file_missing", name=name)
            return None
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
        self._cache[name] = data
        return data

    def file_extensions(self) -> dict[str, list[str]]:
        data = self.get_raw("file_extensions.json")
        return data if isinstance(data, dict) else {}

    def owasp_snippet(self, max_chars: int = 4000) -> str:
        data = self.get_raw("owasp_rules.json")
        if not data:
            return ""
        text = json.dumps(data, indent=2)[:max_chars]
        return f"OWASP reference (truncated):\n{text}"

    def tech_tool_hints(self, needle: str, max_items: int = 12) -> str:
        data = self.get_raw("tech_correlations.json")
        if not data or not needle:
            return ""
        needle_l = needle.lower()
        lines: list[str] = []
        if isinstance(data, dict):
            for k, v in data.items():
                if needle_l in str(k).lower():
                    lines.append(f"- {k}: {v}")
                elif isinstance(v, (dict, list)) and needle_l in json.dumps(v).lower():
                    lines.append(f"- {k}: {str(v)[:200]}")
        if isinstance(data, list):
            for item in data[:50]:
                s = json.dumps(item)
                if needle_l in s.lower():
                    lines.append(s[:300])
        return "\n".join(lines[:max_items])

    def port_hints(self, port: int | str, max_chars: int = 1500) -> str:
        data = self.get_raw("port_correlations.json")
        if not data:
            return ""
        blob = json.dumps(data)
        key = str(port)
        if key in blob:
            idx = blob.find(key)
            return blob[max(0, idx - 100) : idx + max_chars]
        return blob[:max_chars]

    def verification_strings(self) -> list[str]:
        data = self.get_raw("verification_patterns.json")
        if not isinstance(data, dict):
            return []
        out: list[str] = []
        for _k, v in data.items():
            if isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        out.append(item)
        return out

    def waf_body_regexes(self) -> list[tuple[str, str, float]]:
        """Return (regex, waf_name, confidence) from waf_signatures body_signatures."""
        data = self.get_raw("waf_signatures.json")
        if not isinstance(data, dict):
            return []
        body = data.get("body_signatures") or []
        out: list[tuple[str, str, float]] = []
        for row in body:
            if not isinstance(row, dict):
                continue
            pat = row.get("pattern") or ""
            waf = row.get("waf") or "unknown"
            conf = float(row.get("confidence", 0.5))
            if pat:
                out.append((pat, waf, conf))
        return out

    def waf_header_checks(self) -> list[dict[str, Any]]:
        data = self.get_raw("waf_signatures.json")
        if not isinstance(data, dict):
            return []
        return list(data.get("header_signatures") or [])

    def skills_keyword_map(self) -> dict[str, str]:
        """keyword (lower) -> relative playbook path e.g. vulnerabilities/xss.md"""
        data = self.get_raw("skills.json")
        if not isinstance(data, dict):
            return {}
        m = data.get("skill_keywords")
        return {str(k).lower(): str(v) for k, v in m.items()} if isinstance(m, dict) else {}

    def list_json_names(self) -> list[str]:
        try:
            return sorted(p.name for p in _data_traversable().iterdir() if p.suffix == ".json")
        except Exception:
            return []

    def context_block(
        self,
        target: str = "",
        phase: str = "",
        max_chars: int = 6000,
    ) -> str:
        """Curated knowledge injection for prompts (bounded size)."""
        if not self.enabled:
            return ""
        parts: list[str] = []
        ext = self.file_extensions()
        if ext:
            parts.append("File extension categories: " + json.dumps(ext)[:800])
        if target:
            host = target.split("//")[-1].split("/")[0].split(":")[0]
            tech = self.tech_tool_hints(host[:20], max_items=5)
            if tech:
                parts.append("Tech correlation hints:\n" + tech)
        owasp = self.owasp_snippet(max_chars=min(2500, max_chars // 2))
        if owasp:
            parts.append(owasp)
        text = "\n\n".join(parts)
        return text[:max_chars]
