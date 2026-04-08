"""ChecklistGenerator — AI-generated pre-pentest checklist."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import structlog

from saber.ai.base import Message
from saber.ai.router import AIRouter
from saber.session import Scope

logger = structlog.get_logger()


@dataclass
class ChecklistItem:
    id: str
    category: str
    description: str
    status: str = "pending"
    auto_validated: bool = False
    details: str = ""


@dataclass
class Checklist:
    target: str
    mode: str
    items: list[ChecklistItem] = field(default_factory=list)
    completed: bool = False

    @property
    def progress(self) -> float:
        if not self.items:
            return 0.0
        done = sum(1 for i in self.items if i.status in ("passed", "skipped"))
        return done / len(self.items) * 100

    def mark(self, item_id: str, status: str, details: str = "") -> None:
        for item in self.items:
            if item.id == item_id:
                item.status = status
                item.details = details
                break
        self.completed = all(i.status in ("passed", "skipped") for i in self.items)


STANDARD_CATEGORIES: dict[str, list[str]] = {
    "Legal & Authorization": [
        "Signed scope agreement obtained",
        "Emergency contacts documented",
        "Rules of engagement defined",
        "Legal authorization documented",
    ],
    "Scope Verification": [
        "In-scope domains/IPs confirmed",
        "Out-of-scope exclusions listed",
        "Wildcard handling clarified",
        "Third-party assets identified",
    ],
    "Environment Setup": [
        "Docker sandbox container running",
        "Tool container updated",
        "Wordlists available",
        "Proxy (Caido) configured",
    ],
    "AI Provider": [
        "Primary AI provider configured",
        "API key validated",
        "Fallback chain ready",
    ],
    "Workspace": [
        "Session directory created",
        "Output directories initialized",
        "Logging configured",
    ],
    "Safety": [
        "Destructive testing flag reviewed",
        "Rate limits configured",
        "WAF evasion policy set",
    ],
}


class ChecklistGenerator:
    """Generates context-aware pre-pentest checklists."""

    def __init__(self, router: AIRouter) -> None:
        self.router = router

    async def generate(
        self,
        target: str,
        mode: str,
        scope: Scope | None = None,
        context: dict[str, Any] | None = None,
    ) -> Checklist:
        checklist = Checklist(target=target, mode=mode)

        item_id = 0
        for category, items in STANDARD_CATEGORIES.items():
            for desc in items:
                checklist.items.append(ChecklistItem(
                    id=f"chk_{item_id:03d}",
                    category=category,
                    description=desc,
                ))
                item_id += 1

        ai_items = await self._generate_mode_specific(target, mode, context)
        for ai_item in ai_items:
            checklist.items.append(ChecklistItem(
                id=f"chk_{item_id:03d}",
                category=ai_item.get("category", "Mode-Specific"),
                description=ai_item.get("description", ""),
            ))
            item_id += 1

        logger.info("checklist_generated", target=target, mode=mode, items=len(checklist.items))
        return checklist

    async def _generate_mode_specific(
        self, target: str, mode: str, context: dict[str, Any] | None = None
    ) -> list[dict[str, str]]:
        prompt = (
            f"Generate 3-5 pre-pentest checklist items specific to:\n"
            f"- Target: {target}\n"
            f"- Mode: {mode}\n\n"
            "Return JSON array: [{\"category\": \"...\", \"description\": \"...\"}]"
        )

        try:
            response = await self.router.generate([Message(role="user", content=prompt)])
            return json.loads(response.content)
        except Exception:
            return []
