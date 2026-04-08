"""Live sandbox workspace file tree (session directory on disk)."""

from __future__ import annotations

from pathlib import Path

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import RichLog, Static


def _fmt_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n // 1024} KB"
    return f"{n // (1024 * 1024)} MB"


class WorkspacePanel(VerticalScroll):
    """Lists files under ~/.saber/workspace/<session_id> (or equivalent)."""

    DEFAULT_CSS = """
    WorkspacePanel {
        height: 1fr;
        min-height: 8;
        border: tall $secondary;
        background: $surface 40%;
        padding: 0 1;
    }
    WorkspacePanel #ws-title {
        text-style: bold;
        color: $secondary;
        margin-bottom: 1;
    }
    WorkspacePanel RichLog {
        height: 1fr;
        max-height: 24;
    }
    """

    def compose(self) -> ComposeResult:
        yield Static("◇ SANDBOX WORKSPACE", id="ws-title")
        yield RichLog(
            highlight=False,
            markup=True,
            wrap=False,
            max_lines=200,
            id="ws-log",
        )

    def refresh_listing(self, root: Path | None, *, max_files: int = 120, max_depth: int = 5) -> None:
        log = self.query_one("#ws-log", RichLog)
        log.clear()
        if root is None or not root.exists():
            log.write("[dim]No workspace path yet — start a session first.[/dim]")
            return

        log.write(f"[bold white]{root}[/bold white]")
        count = 0

        def walk(current: Path, depth: int, prefix: str) -> None:
            nonlocal count
            if depth > max_depth or count >= max_files:
                return
            try:
                entries = sorted(
                    current.iterdir(),
                    key=lambda p: (not p.is_dir(), p.name.lower()),
                )
            except (OSError, PermissionError):
                log.write(f"{prefix}[red]! access denied[/red]")
                return

            for p in entries:
                if count >= max_files:
                    log.write("[dim]… truncated (limit reached) …[/dim]")
                    return
                if p.name.startswith("."):
                    continue
                try:
                    if p.is_dir():
                        log.write(f"{prefix}[cyan bold]▸ {p.name}/[/cyan bold]")
                        count += 1
                        walk(p, depth + 1, prefix + "  ")
                    else:
                        sz = p.stat().st_size
                        log.write(
                            f"{prefix}[white]• {p.name}[/white] [dim]{_fmt_size(sz)}[/dim]"
                        )
                        count += 1
                except OSError:
                    log.write(f"{prefix}[dim]? {p.name}[/dim]")
                    count += 1

        walk(root, 0, "")
