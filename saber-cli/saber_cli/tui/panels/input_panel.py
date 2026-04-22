"""Command input with live suggestions."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Input, Static


HINTS = [
    "full recon on <target>",
    "port scan <target>",
    "run nuclei on <target>",
    "test for sqli on <url>",
    "spawn xss specialist on <url>",
    "take screenshot of <url>",
    "generate report",
    "status",
    "autonomous --mode stealth",
    "autonomous <target> --mode aggressive",
    "target https://example.com",
    "mode RED_TEAM",
    "exit",
]


class InputPanel(Vertical):
    """Bottom command bar with hints."""

    DEFAULT_CSS = """
    InputPanel {
        dock: bottom;
        height: auto;
        max-height: 6;
        padding: 0 1 1 1;
        background: $surface;
        border-top: heavy $primary;
    }
    InputPanel #hint {
        color: $text-muted;
        height: 1;
        margin-bottom: 1;
    }
    InputPanel Input {
        border: tall $secondary;
    }
    InputPanel Input:focus {
        border: tall $primary;
    }
    """

    def compose(self) -> ComposeResult:
        yield Static(
            "Enter an objective or meta command (target, mode, autonomous, status, spawn, …)",
            id="hint",
        )
        yield Input(placeholder="Objective or command… ", id="command-input")

    def on_input_changed(self, event: Input.Changed) -> None:
        hint_widget = self.query_one("#hint", Static)
        text = event.value.lower()
        if not text:
            hint_widget.update(
                "Enter an objective or meta command (target, mode, autonomous, status, spawn, …)"
            )
            return

        matching = [h for h in HINTS if text in h.lower()]
        if matching:
            hint_widget.update(f"Suggestions:  {'  ·  '.join(matching[:4])}")
        else:
            hint_widget.update("[dim]Ctrl+P palette · Ctrl+R refresh panels · Ctrl+L clear log[/dim]")
