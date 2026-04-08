"""SkillLoader — parses and validates YAML skill files."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import structlog
from pydantic import BaseModel, Field
from ruamel.yaml import YAML

logger = structlog.get_logger()

yaml = YAML(typ="safe")


class SkillStep(BaseModel):
    id: str
    description: str = ""
    tool: str = ""
    action: str = ""
    args: str = ""
    timeout: int = 300
    condition: str = ""


class FPRule(BaseModel):
    pattern: str
    action: str


class SkillDefinition(BaseModel):
    name: str
    version: str = "1.0"
    description: str = ""
    author: str = ""
    tags: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    phase: list[str] = Field(default_factory=list)
    modes: list[str] = Field(default_factory=list)
    inputs: list[dict[str, Any]] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    steps: list[SkillStep] = Field(default_factory=list)
    thinking_hints: str = ""
    playbook_md: str = ""
    fp_rules: list[FPRule] = Field(default_factory=list)
    source_path: str = ""


class SkillLoader:
    """Loads and validates YAML skill files from directories."""

    def __init__(self) -> None:
        self._cache: dict[str, SkillDefinition] = {}

    def load_file(self, path: Path) -> SkillDefinition:
        if str(path) in self._cache:
            return self._cache[str(path)]

        with open(path, "r", encoding="utf-8") as f:
            data = yaml.load(f)

        if not data or not isinstance(data, dict):
            raise ValueError(f"Invalid skill file: {path}")

        skill = SkillDefinition.model_validate(data)
        skill.source_path = str(path)
        self._cache[str(path)] = skill
        logger.debug("skill_loaded", name=skill.name, path=str(path))
        return skill

    def load_directory(self, directory: Path) -> list[SkillDefinition]:
        skills: list[SkillDefinition] = []
        if not directory.exists():
            return skills

        for yaml_file in sorted(directory.rglob("*.yaml")):
            try:
                skills.append(self.load_file(yaml_file))
            except Exception as exc:
                logger.warning("skill_load_error", path=str(yaml_file), error=str(exc))
        return skills

    def load_all(self, directories: list[Path]) -> list[SkillDefinition]:
        all_skills: list[SkillDefinition] = []
        for d in directories:
            all_skills.extend(self.load_directory(d))
        return all_skills
