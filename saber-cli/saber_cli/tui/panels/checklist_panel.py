"""Pre-engagement checklist status."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import RichLog, Static


class ChecklistPanel(VerticalScroll):
    """Operational checklist before heavy testing."""

    DEFAULT_CSS = """
    ChecklistPanel {
        height: 14;
        border: round $success;
        background: $boost 35%;
        padding: 0 1;
    }
    ChecklistPanel #cl-title {
        text-style: bold;
        color: $success;
        margin-bottom: 1;
    }
    ChecklistPanel RichLog {
        max-height: 12;
    }
    """

    def compose(self) -> ComposeResult:
        yield Static("☑ PRE-ENGAGEMENT CHECKLIST", id="cl-title")
        yield RichLog(highlight=True, markup=True, wrap=True, max_lines=50, id="checklist-log")

    def update_checklist(self, items: list[dict]) -> None:
        log = self.query_one("#checklist-log", RichLog)
        log.clear()
        for item in items:
            status = item.get("status", "pending")
            desc = item.get("description", "")
            if status == "passed":
                icon = "[green]\u2713[/green]"
            elif status == "failed":
                icon = "[red]\u2717[/red]"
            else:
                icon = "[yellow]\u25cb[/yellow]"
            log.write(f"{icon} {desc}")
