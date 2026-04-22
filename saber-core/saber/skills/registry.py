"""SkillRegistry — keyword-to-skill mapping with auto-selection."""

from __future__ import annotations

from pathlib import Path

import structlog

from saber.config import SABER_HOME
from saber.knowledge.store import KnowledgeStore
from saber.skills.loader import SkillDefinition, SkillLoader
from saber.skills.md_loader import load_markdown_directory

logger = structlog.get_logger()

BUILTIN_SKILLS_DIR = Path(__file__).parent / "builtin"
USER_SKILLS_DIR = SABER_HOME / "skills"
COMMUNITY_AIRECON_DIR = Path(__file__).parent / "community" / "airecon_skills"


class SkillRegistry:
    """Manages skill discovery, registration, and keyword-based lookup."""

    def __init__(self) -> None:
        self._loader = SkillLoader()
        self._skills: dict[str, SkillDefinition] = {}
        self._keyword_map: dict[str, list[str]] = {}

    def load_builtin(self) -> None:
        skills = self._loader.load_directory(BUILTIN_SKILLS_DIR)
        for skill in skills:
            self.register(skill)

    def load_user_skills(self) -> None:
        skills = self._loader.load_directory(USER_SKILLS_DIR)
        for skill in skills:
            self.register(skill)

    def load_community_airecon(self, knowledge: KnowledgeStore | None = None) -> None:
        """Load Markdown playbooks from skills/community/airecon_skills and skills.json keywords."""
        if not COMMUNITY_AIRECON_DIR.is_dir():
            logger.warning("community_skills_missing", path=str(COMMUNITY_AIRECON_DIR))
            return

        md_skills = load_markdown_directory(COMMUNITY_AIRECON_DIR)
        path_to_name: dict[str, str] = {}
        for skill in md_skills:
            self.register(skill)
            path_to_name[skill.source_path] = skill.name

        store = knowledge or KnowledgeStore(enabled=True)
        kw_map = store.skills_keyword_map()
        for keyword, rel_path in kw_map.items():
            rel_norm = rel_path.replace("\\", "/")
            skill_name = path_to_name.get(rel_norm)
            if not skill_name:
                continue
            if keyword not in self._keyword_map:
                self._keyword_map[keyword] = []
            if skill_name not in self._keyword_map[keyword]:
                self._keyword_map[keyword].append(skill_name)

        logger.info(
            "community_skills_loaded",
            md_count=len(md_skills),
            keyword_links=len(kw_map),
        )

    def load_all(self, knowledge: KnowledgeStore | None = None) -> None:
        """Load built-in essentials, community Markdown playbooks, then user overrides."""
        self.load_builtin_essentials()
        self.load_community_airecon(knowledge)
        self.load_user_skills()

    def load_builtin_essentials(self) -> None:
        """Load a small, explicit built-in subset used by core runtime.

        We avoid loading every YAML built-in by default; this keeps behavior stable while
        enabling core capabilities (e.g. RAG memory recall skill).
        """
        candidates = [
            BUILTIN_SKILLS_DIR / "rag-recall.yaml",
        ]
        loaded = 0
        for path in candidates:
            if not path.is_file():
                continue
            try:
                skill = self._loader.load_file(path)
                self.register(skill)
                loaded += 1
            except Exception as exc:
                logger.warning("builtin_skill_load_error", path=str(path), error=str(exc))

        if loaded:
            logger.info("builtin_essential_skills_loaded", count=loaded)

    def register(self, skill: SkillDefinition) -> None:
        self._skills[skill.name] = skill
        for kw in skill.keywords:
            kw_lower = kw.lower()
            if kw_lower not in self._keyword_map:
                self._keyword_map[kw_lower] = []
            if skill.name not in self._keyword_map[kw_lower]:
                self._keyword_map[kw_lower].append(skill.name)
        for tag in skill.tags:
            tag_lower = tag.lower()
            if tag_lower not in self._keyword_map:
                self._keyword_map[tag_lower] = []
            if skill.name not in self._keyword_map[tag_lower]:
                self._keyword_map[tag_lower].append(skill.name)

    def get(self, name: str) -> SkillDefinition | None:
        return self._skills.get(name)

    def search(self, query: str) -> list[SkillDefinition]:
        """Find skills matching a natural language query via keyword overlap."""
        query_words = set(query.lower().split())
        scored: list[tuple[float, SkillDefinition]] = []

        for skill in self._skills.values():
            score = 0.0
            skill_keywords = {k.lower() for k in skill.keywords + skill.tags}
            skill_keywords.add(skill.name.lower())

            for word in query_words:
                if word in skill_keywords:
                    score += 2.0
                for kw in skill_keywords:
                    if word in kw or kw in word:
                        score += 0.5
                        break

            if score > 0:
                scored.append((score, skill))

        scored.sort(key=lambda x: x[0], reverse=True)
        return [s for _, s in scored]

    def find_by_keyword(self, keyword: str) -> list[SkillDefinition]:
        names = self._keyword_map.get(keyword.lower(), [])
        return [self._skills[n] for n in names if n in self._skills]

    def find_by_phase(self, phase: str) -> list[SkillDefinition]:
        """Skills with empty ``phase`` apply to all phases (e.g. Markdown community playbooks)."""
        p = phase.upper()
        out: list[SkillDefinition] = []
        for s in self._skills.values():
            if not s.phase:
                out.append(s)
            elif p in {x.upper() for x in s.phase}:
                out.append(s)
        return out

    def find_by_mode(self, mode: str) -> list[SkillDefinition]:
        """Skills with empty ``modes`` apply to all modes."""
        m = mode.upper()
        out: list[SkillDefinition] = []
        for s in self._skills.values():
            if not s.modes:
                out.append(s)
            elif m in {x.upper() for x in s.modes}:
                out.append(s)
        return out

    def list_all(self) -> list[SkillDefinition]:
        return list(self._skills.values())

    @property
    def count(self) -> int:
        return len(self._skills)
