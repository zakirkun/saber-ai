"""Agent output stream — tool results and model responses."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import RichLog, Static


class OutputPanel(Vertical):
    """Primary scrollable log for the autonomous agent."""

    DEFAULT_CSS = """
    OutputPanel {
        height: 1fr;
        border: round $accent;
        background: $panel 25%;
        padding: 0 1;
    }
    OutputPanel #output-title {
        text-style: bold;
        color: $accent;
        margin-bottom: 1;
        height: 1;
    }
    OutputPanel RichLog {
        height: 1fr;
    }
    """

    def compose(self) -> ComposeResult:
        yield Static("▣ AGENT OUTPUT STREAM", id="output-title")
        yield RichLog(highlight=True, markup=True, wrap=True, id="output-log")

    def write(self, text: str) -> None:
        log = self.query_one("#output-log", RichLog)
        if text.startswith("[THINKING]"):
            log.write(f"[dim cyan]{text}[/dim cyan]")
        elif text.startswith("[PLAN]"):
            log.write(f"[bold magenta]{text}[/bold magenta]")
        elif text.startswith("[DEEP-THINK]"):
            log.write(f"[magenta]{text}[/magenta]")
        elif text.startswith("[RESEARCH]"):
            log.write(f"[blue]{text}[/blue]")
        elif text.startswith("[AUTO]"):
            log.write(f"[bold yellow]{text}[/bold yellow]")
        elif text.startswith("[CMD]"):
            log.write(f"[bold cyan]{text}[/bold cyan]")
        elif text.startswith("[OUT]"):
            log.write(f"[white]{text}[/white]")
        elif text.startswith("[ERROR]"):
            log.write(f"[bold red]{text}[/bold red]")
        elif text.startswith("[DONE]"):
            log.write(f"[bold green]{text}[/bold green]")
        elif text.startswith("[CHECKPOINT]") or text.startswith("[SELF-EVAL]"):
            log.write(f"[yellow]{text}[/yellow]")
        elif text.startswith("[ITER"):
            log.write(f"[bright_white]{text}[/bright_white]")
        else:
            log.write(text)

    def clear_output(self) -> None:
        log = self.query_one("#output-log", RichLog)
        log.clear()
