"""Context / memory slice (placeholder for future transcript injection)."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import RichLog, Static


class MemoryPanel(VerticalScroll):
    """Reserved for live context preview; shows hints until wired to agent memory."""

    DEFAULT_CSS = """
    MemoryPanel {
        height: 14;
        border: round $warning;
        background: $boost 35%;
        padding: 0 1;
    }
    MemoryPanel #mem-title {
        text-style: bold;
        color: $warning;
        margin-bottom: 1;
    }
    MemoryPanel RichLog {
        max-height: 12;
    }
    """

    def compose(self) -> ComposeResult:
        yield Static("◎ CONTEXT BUFFER", id="mem-title")
        yield RichLog(highlight=True, markup=True, wrap=True, max_lines=80, id="memory-log")

    def update_memory(self, entries: list[dict[str, str]]) -> None:
        log = self.query_one("#memory-log", RichLog)
        log.clear()
        for entry in entries[-10:]:
            role = entry.get("role", "?")
            content = entry.get("content", "")[:150]
            if role == "tool":
                log.write(f"[dim green][tool][/dim green] {content}")
            elif role == "system":
                log.write(f"[dim cyan][sys][/dim cyan] {content}")
            else:
                log.write(f"[dim][{role}][/dim] {content}")
