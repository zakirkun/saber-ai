"""`saber mode` — list and set operation modes."""

from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from saber.config import load_config
from saber.modes.registry import ModeRegistry
from saber.session import SessionManager

mode_app = typer.Typer()
console = Console()


@mode_app.command("list")
def mode_list() -> None:
    """List all available operation modes."""
    registry = ModeRegistry()
    table = Table(title="Operation Modes")
    table.add_column("Mode", style="cyan bold")
    table.add_column("Description")
    table.add_column("Aggressiveness", justify="center")
    table.add_column("Phases")

    for m in registry.list_all():
        table.add_row(
            m.name,
            m.description,
            str(m.aggressiveness),
            ", ".join(m.phases[:4]) + ("..." if len(m.phases) > 4 else ""),
        )

    console.print(table)


@mode_app.command("set")
def mode_set(
    mode_name: str = typer.Argument(..., help="Mode name to set"),
    session_id: Optional[str] = typer.Option(None, "--session", "-s", help="Session ID to update"),
) -> None:
    """Set the active operation mode."""
    registry = ModeRegistry()
    mode = registry.get(mode_name)
    if not mode:
        console.print(f"[red]Unknown mode: {mode_name}[/red]")
        console.print(f"Available: {', '.join(registry.names)}")
        raise typer.Exit(1)

    if session_id:
        config = load_config()
        mgr = SessionManager(config)
        try:
            session = mgr.load(session_id)
            session.mode = mode.name
            mgr.save(session)
            console.print(f"[green]Session {session_id} mode set to:[/green] {mode.name} — {mode.description}")
        except FileNotFoundError:
            console.print(f"[red]Session not found: {session_id}[/red]")
            raise typer.Exit(1)
    else:
        console.print(f"[green]Mode set to:[/green] {mode.name} — {mode.description}")
        console.print("[dim]Tip: use --session ID to persist to a session[/dim]")
