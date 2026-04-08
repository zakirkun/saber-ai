"""`saber workspace` — open, list, export workspace."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from saber.config import load_config
from saber.session import SessionManager

workspace_app = typer.Typer()
console = Console()


@workspace_app.command("list")
def workspace_list() -> None:
    """List all workspace directories."""
    config = load_config()
    base = Path(config.workspace.base_dir).expanduser()
    if not base.exists():
        console.print("[yellow]No workspaces found.[/yellow]")
        return

    table = Table(title="Workspaces")
    table.add_column("Session ID", style="cyan")
    table.add_column("Size")
    table.add_column("Files")

    for child in sorted(base.iterdir()):
        if child.is_dir():
            files = list(child.rglob("*"))
            file_count = len([f for f in files if f.is_file()])
            total_size = sum(f.stat().st_size for f in files if f.is_file())
            size_str = f"{total_size / 1024:.1f} KB" if total_size < 1024 * 1024 else f"{total_size / 1024 / 1024:.1f} MB"
            table.add_row(child.name[:16], size_str, str(file_count))

    console.print(table)


@workspace_app.command("open")
def workspace_open(
    session_id: str = typer.Argument(None, help="Session ID (latest if omitted)"),
) -> None:
    """Open workspace directory in file explorer."""
    config = load_config()
    base = Path(config.workspace.base_dir).expanduser()

    if session_id:
        target = base / session_id
    else:
        mgr = SessionManager(config)
        sessions = mgr.list_sessions()
        if not sessions:
            console.print("[yellow]No sessions found.[/yellow]")
            return
        target = base / sessions[-1].id

    if not target.exists():
        console.print(f"[red]Workspace not found: {target}[/red]")
        return

    if sys.platform == "win32":
        subprocess.Popen(["explorer", str(target)])
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(target)])
    else:
        subprocess.Popen(["xdg-open", str(target)])

    console.print(f"[green]Opened:[/green] {target}")


@workspace_app.command("export")
def workspace_export(
    fmt: str = typer.Option("pdf", "--format", "-f", help="Export format (pdf, html, markdown)"),
    session_id: str = typer.Argument(None, help="Session ID"),
) -> None:
    """Export workspace report."""
    console.print(f"[cyan]Exporting workspace as {fmt}...[/cyan]")
    console.print("[dim]Use `saber start` for full export functionality.[/dim]")
