"""Load vendored AIRecon prompts with ~/.saber overrides and SABER system text."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

from saber.ai.base import Message
from saber.config import SABER_HOME, SaberConfig
from saber.knowledge.store import KnowledgeStore

_VENDOR_PROMPTS = "saber.vendor.airecon_promax"
_SABER_PROMPTS = "saber.prompts"


class PromptCatalog:
    """Resolves prompt file paths: package vendor → saber.prompts → ~/.saber/prompts."""

    def __init__(self, config: SaberConfig | None = None) -> None:
        self.config = config
        self._override_dir = SABER_HOME / "prompts"

    def _read_override(self, relative: str) -> str | None:
        path = self._override_dir / relative
        if path.is_file():
            return path.read_text(encoding="utf-8")
        return None

    def _read_vendor(self, relative: str) -> str | None:
        try:
            root = resources.files(_VENDOR_PROMPTS)
            p = root.joinpath("prompts").joinpath(relative)
            if p.is_file():
                return p.read_text(encoding="utf-8")
        except Exception:
            pass
        return None

    def _read_saber_package(self, name: str) -> str | None:
        try:
            root = resources.files(_SABER_PROMPTS)
            p = root.joinpath(name)
            if p.is_file():
                return p.read_text(encoding="utf-8")
        except Exception:
            pass
        fallback = Path(__file__).resolve().parent / name
        if fallback.is_file():
            return fallback.read_text(encoding="utf-8")
        return None

    def load(self, relative: str) -> str:
        text = self._read_override(relative)
        if text is not None:
            return text
        text = self._read_vendor(relative)
        if text is not None:
            return text
        return ""

    def system_saber(self) -> str:
        t = self._read_override("system_saber.txt")
        if t:
            return t
        return self._read_saber_package("system_saber.txt") or ""

    def mode_attachment(self, mode: str) -> str:
        mode_u = mode.upper()
        if mode_u == "BUG_BOUNTY":
            return self.load("bugbounty.txt")
        if mode_u == "CTF":
            return self.load("system_ctf.txt")
        if self.config and self.config.prompts.profile == "testing":
            return self.load("testing.txt")
        return self.load("penetration_test.txt")

    def phase_attachment(self, phase: str) -> str:
        if self.config is not None and not self.config.prompts.inject_phase_prompts:
            return ""
        mapping = {
            "RECON": "phases/recon.txt",
            "ANALYZE": "phases/analysis.txt",
            "EXPLOIT": "phases/exploit.txt",
            "REPORT": "phases/report.txt",
        }
        rel = mapping.get(phase.upper())
        return self.load(rel) if rel else ""

    def optional_upstream_system(self, max_chars: int = 8000) -> str:
        """Truncated AIRecon system.txt for extra methodology (optional)."""
        raw = self.load("system.txt")
        if not raw:
            return ""
        return raw[:max_chars] + ("\n...[truncated]" if len(raw) > max_chars else "")


def build_prompt_messages(
    *,
    mode: str,
    phase: str,
    target: str,
    objective: str,
    config: SaberConfig,
    knowledge: KnowledgeStore | None = None,
    extra_context: dict[str, Any] | None = None,
) -> list[Message]:
    """Build system + user messages for planner-style calls."""
    catalog = PromptCatalog(config)
    parts: list[str] = []

    saber_sys = catalog.system_saber()
    if saber_sys:
        parts.append(saber_sys)

    mode_doc = catalog.mode_attachment(mode)
    if mode_doc:
        parts.append(f"## Mode guidance\n{mode_doc[:12000]}")

    phase_doc = catalog.phase_attachment(phase)
    if phase_doc:
        parts.append(f"## Phase guidance\n{phase_doc[:8000]}")

    if config.prompts.use_airecon_knowledge and knowledge and knowledge.enabled:
        kblock = knowledge.context_block(target=target, phase=phase, max_chars=config.knowledge.max_context_chars)
        if kblock:
            parts.append(f"## Knowledge base (curated)\n{kblock}")

    if extra_context:
        lines = "\n".join(f"- {k}: {v}" for k, v in extra_context.items() if v is not None)
        if lines:
            parts.append(f"## Session context\n{lines}")

    system_content = "\n\n".join(parts)
    user_content = f"Target: {target}\nObjective: {objective}"

    return [
        Message(role="system", content=system_content),
        Message(role="user", content=user_content),
    ]


def build_fp_system_addon(config: SaberConfig, knowledge: KnowledgeStore | None) -> str:
    """Short system prefix for false-positive AI checks."""
    catalog = PromptCatalog(config)
    base = catalog.system_saber()
    if not config.prompts.use_airecon_knowledge or not knowledge or not knowledge.enabled:
        return base
    snippet = knowledge.owasp_snippet(max_chars=2000)
    if not snippet:
        return base
    return f"{base}\n\n## Reference\n{snippet}"
