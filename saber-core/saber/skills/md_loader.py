"""Load Markdown playbooks (airecon-skills style) into SkillDefinition."""

from __future__ import annotations

import re
from pathlib import Path

import structlog

from saber.skills.loader import SkillDefinition

logger = structlog.get_logger()

_INDICATORS_RE = re.compile(r"^indicators:\s*(.+)$", re.MULTILINE | re.IGNORECASE)

# Documentation / attribution files — not executable playbooks (avoid selecting CREDITS, README, etc.)
_SKIP_MD_BASENAMES: frozenset[str] = frozenset(
    n.lower()
    for n in (
        "CREDITS.md",
        "README.md",
        "LICENSE.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "CODE_OF_CONDUCT.md",
        "SECURITY.md",
    )
)


def _is_skippable_doc_markdown(path: Path) -> bool:
    key = path.name.lower()
    if key in _SKIP_MD_BASENAMES:
        return True
    if key.startswith("readme."):
        return True
    return False


def load_markdown_skill(path: Path, base: Path | None = None) -> SkillDefinition:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    title = path.stem.replace("_", " ")
    if lines and lines[0].lstrip().startswith("#"):
        title = lines[0].lstrip("#").strip() or title

    indicators_line = ""
    m = _INDICATORS_RE.search(text)
    if m:
        indicators_line = m.group(1).strip()

    keywords: list[str] = []
    if indicators_line:
        keywords = [k.strip().lower() for k in re.split(r"[,|]", indicators_line) if k.strip()]

    if base is not None:
        try:
            rel = path.relative_to(base).as_posix()
        except ValueError:
            rel = path.as_posix()
    else:
        rel = path.as_posix()

    slug = rel.replace("/", "_").replace(".md", "").replace("-", "_")
    name = f"md_{slug}" if slug else f"md_{path.stem}"
    return SkillDefinition(
        name=name,
        version="1.0",
        description=f"Markdown playbook: {title}",
        author="airecon-skills",
        tags=[path.parent.name],
        keywords=keywords or [path.stem.lower()],
        phase=[],
        modes=[],
        inputs=[],
        tools=[],
        steps=[],
        thinking_hints=text,
        playbook_md=text,
        source_path=rel,
    )


def load_markdown_directory(root: Path) -> list[SkillDefinition]:
    skills: list[SkillDefinition] = []
    if not root.exists():
        return skills
    for md in sorted(root.rglob("*.md")):
        if _is_skippable_doc_markdown(md):
            logger.debug("md_skill_skip_doc", path=str(md))
            continue
        try:
            skills.append(load_markdown_skill(md, base=root))
        except Exception as exc:
            logger.warning("md_skill_load_error", path=str(md), error=str(exc))
    return skills
