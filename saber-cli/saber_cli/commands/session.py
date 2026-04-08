"""`saber session` — list, resume, delete sessions."""

from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from saber.config import load_config
from saber.session import SessionManager

session_app = typer.Typer()
console = Console()


@session_app.command("list")
def session_list() -> None:
    """List all saved sessions."""
    config = load_config()
    mgr = SessionManager(config)
    sessions = mgr.list_sessions()

    if not sessions:
        console.print("[yellow]No sessions found.[/yellow]")
        return

    table = Table(title="SABER Sessions")
    table.add_column("ID", style="cyan")
    table.add_column("Target", style="green")
    table.add_column("Mode")
    table.add_column("Phase")
    table.add_column("Status")
    table.add_column("Findings", justify="right")
    table.add_column("Created")

    for s in sessions:
        table.add_row(
            s.id[:12],
            s.target or "-",
            s.mode,
            s.current_phase.value,
            s.status.value,
            str(len(s.findings)),
            s.created_at[:19],
        )

    console.print(table)


@session_app.command("resume")
def session_resume(session_id: str = typer.Argument(..., help="Session ID to resume")) -> None:
    """Resume a saved session."""
    from saber_cli.commands.start import start

    start(session_id=session_id)


@session_app.command("delete")
def session_delete(session_id: str = typer.Argument(..., help="Session ID to delete")) -> None:
    """Delete a saved session."""
    config = load_config()
    mgr = SessionManager(config)

    try:
        mgr.delete(session_id)
        console.print(f"[green]Session {session_id} deleted.[/green]")
    except Exception as exc:
        console.print(f"[red]Error: {exc}[/red]")
