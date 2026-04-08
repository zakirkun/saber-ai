"""Popup file explorer — browse & edit files in the sandbox workspace."""

from __future__ import annotations

from pathlib import Path

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DirectoryTree,
    Static,
    TextArea,
)

from saber.tools.sandbox import Sandbox


class _FilteredTree(DirectoryTree):
    """DirectoryTree that hides dotfiles."""

    def filter_paths(self, paths: list[Path]) -> list[Path]:
        return [p for p in paths if not p.name.startswith(".")]


class FileExplorerModal(ModalScreen[None]):
    """Modal popup for browsing and editing sandbox workspace files.

    All file I/O is routed through the :class:`Sandbox` instance which
    enforces path-traversal protection so the user can never escape
    ``~/.saber/workspace/<session_id>``.
    """

    BINDINGS = [
        Binding("escape", "close", "Close", show=True),
        Binding("ctrl+s", "save", "Save file", show=True),
    ]

    DEFAULT_CSS = """
    FileExplorerModal {
        align: center middle;
    }

    #fe-dialog {
        width: 92%;
        height: 88%;
        border: thick $primary 60%;
        background: $surface;
    }

    /* ── header ─────────────────────────────────────── */
    #fe-header {
        dock: top;
        height: 3;
        padding: 1 2;
        background: $panel;
        border-bottom: heavy $primary 40%;
    }
    #fe-title {
        text-style: bold;
        color: $primary;
        width: 1fr;
    }
    #fe-close-btn {
        min-width: 3;
        background: transparent;
        color: $error;
        text-style: bold;
        border: none;
    }
    #fe-close-btn:hover {
        background: $error 25%;
    }

    /* ── body: tree + editor ────────────────────────── */
    #fe-body {
        height: 1fr;
    }
    #fe-tree-pane {
        width: 32;
        min-width: 24;
        height: 1fr;
        border-right: tall $secondary 30%;
        padding: 0 1;
        background: $surface 60%;
    }
    #fe-tree-pane #tree-label {
        text-style: bold;
        color: $secondary;
        height: 1;
        margin: 1 0;
    }
    #fe-tree-pane DirectoryTree {
        height: 1fr;
        scrollbar-size: 1 1;
    }
    #fe-editor-pane {
        width: 1fr;
        height: 1fr;
        padding: 0 1;
    }
    #fe-editor-pane #editor-label {
        text-style: bold;
        color: $accent;
        height: 1;
        margin: 1 0;
    }
    #fe-editor-pane TextArea {
        height: 1fr;
    }

    /* ── footer / status bar ───────────────────────── */
    #fe-footer {
        dock: bottom;
        height: 3;
        padding: 0 2;
        background: $panel;
        border-top: heavy $secondary 30%;
    }
    #fe-status {
        width: 1fr;
        color: $text-muted;
        content-align-vertical: middle;
    }
    #fe-footer .fe-btn {
        min-width: 12;
        margin-left: 1;
    }
    #fe-save-btn {
        background: $success;
        color: $background;
        text-style: bold;
    }
    #fe-save-btn:hover {
        background: $success 80%;
    }
    #fe-refresh-btn {
        background: $secondary;
        color: $background;
        text-style: bold;
    }
    #fe-refresh-btn:hover {
        background: $secondary 80%;
    }
    """

    def __init__(self, sandbox: Sandbox) -> None:
        super().__init__()
        self._sandbox = sandbox
        self._current_rel: str | None = None
        self._dirty = False

    # ── compose ──────────────────────────────────────

    def compose(self) -> ComposeResult:
        sid = self._sandbox.session_id
        with Vertical(id="fe-dialog"):
            with Horizontal(id="fe-header"):
                yield Static(
                    f"◈ FILE EXPLORER — [cyan]{sid[:12]}[/cyan]",
                    id="fe-title",
                )
                yield Button("✕", id="fe-close-btn")
            with Horizontal(id="fe-body"):
                with Vertical(id="fe-tree-pane"):
                    yield Static("WORKSPACE", id="tree-label")
                    yield _FilteredTree(str(self._sandbox.base), id="fe-tree")
                with Vertical(id="fe-editor-pane"):
                    yield Static("EDITOR", id="editor-label")
                    yield TextArea(
                        "",
                        language="python",
                        show_line_numbers=True,
                        read_only=False,
                        id="fe-editor",
                    )
            with Horizontal(id="fe-footer"):
                yield Static(
                    f"[dim]{self._sandbox.base}[/dim]",
                    id="fe-status",
                )
                yield Button("⟳ Refresh", id="fe-refresh-btn", classes="fe-btn")
                yield Button("💾 Save", id="fe-save-btn", classes="fe-btn")

    # ── tree events ──────────────────────────────────

    def on_directory_tree_file_selected(self, event: DirectoryTree.FileSelected) -> None:
        abs_path = Path(event.path)
        try:
            rel = str(abs_path.relative_to(self._sandbox.base))
        except ValueError:
            self._set_status("[red]File is outside sandbox boundary.[/red]")
            return
        self._open_file(rel)

    # ── button events ────────────────────────────────

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn = event.button.id
        if btn == "fe-close-btn":
            self.action_close()
        elif btn == "fe-save-btn":
            self.action_save()
        elif btn == "fe-refresh-btn":
            self._refresh_tree()

    # ── actions ──────────────────────────────────────

    def action_close(self) -> None:
        self.dismiss(None)

    def action_save(self) -> None:
        if self._current_rel is None:
            self._set_status("[yellow]No file selected.[/yellow]")
            return

        editor = self.query_one("#fe-editor", TextArea)
        content = editor.text

        try:
            saved = self._sandbox.write(self._current_rel, content)
            self._dirty = False
            self._update_editor_label()
            size = saved.stat().st_size
            self._set_status(
                f"[green]Saved[/green] {self._current_rel}  "
                f"[dim]({self._fmt_size(size)})[/dim]"
            )
        except ValueError as exc:
            self._set_status(f"[red]Blocked: {exc}[/red]")
        except OSError as exc:
            self._set_status(f"[red]Save failed: {exc}[/red]")

    # ── text change tracking ─────────────────────────

    def on_text_area_changed(self, _event: TextArea.Changed) -> None:
        if self._current_rel and not self._dirty:
            self._dirty = True
            self._update_editor_label()

    # ── helpers ──────────────────────────────────────

    _LANG_MAP: dict[str, str] = {
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
        ".json": "json",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".toml": "toml",
        ".md": "markdown",
        ".html": "html",
        ".css": "css",
        ".sh": "bash",
        ".bash": "bash",
        ".sql": "sql",
        ".xml": "xml",
        ".rs": "rust",
        ".go": "go",
        ".rb": "ruby",
    }

    def _open_file(self, relative: str) -> None:
        editor = self.query_one("#fe-editor", TextArea)

        try:
            text = self._sandbox.read(relative)
        except ValueError as exc:
            self._set_status(f"[red]Blocked: {exc}[/red]")
            return
        except OSError as exc:
            self._set_status(f"[red]Cannot read: {exc}[/red]")
            return

        suffix = Path(relative).suffix.lower()
        lang = self._LANG_MAP.get(suffix)
        editor.language = lang  # type: ignore[assignment]
        editor.load_text(text)

        self._current_rel = relative
        self._dirty = False
        self._update_editor_label()

        size = (self._sandbox.base / relative).stat().st_size
        self._set_status(
            f"[white]{relative}[/white]  [dim]{self._fmt_size(size)}[/dim]"
        )

    def _refresh_tree(self) -> None:
        self._sandbox.initialize()
        tree = self.query_one("#fe-tree", _FilteredTree)
        tree.reload()
        self._set_status("[cyan]Workspace tree refreshed.[/cyan]")

    def _update_editor_label(self) -> None:
        label = self.query_one("#editor-label", Static)
        if self._current_rel:
            name = Path(self._current_rel).name
            marker = " [yellow]●[/yellow]" if self._dirty else ""
            label.update(f"EDITOR — [white]{name}[/white]{marker}")
        else:
            label.update("EDITOR")

    def _set_status(self, text: str) -> None:
        self.query_one("#fe-status", Static).update(text)

    @staticmethod
    def _fmt_size(n: int) -> str:
        if n < 1024:
            return f"{n} B"
        if n < 1024 * 1024:
            return f"{n // 1024} KB"
        return f"{n // (1024 * 1024)} MB"
