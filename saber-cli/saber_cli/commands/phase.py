"""`saber phase` — list phases and jump to a specific phase."""

from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console

from saber.config import load_config
from saber.session import Phase, SessionManager

phase_app = typer.Typer()
console = Console()


@phase_app.command("list")
def phase_list() -> None:
    """List all pentest phases."""
    for p in Phase:
        console.print(f"  [cyan]{p.value}[/cyan]")


@phase_app.command("jump")
def phase_jump(
    phase_name: str = typer.Argument(..., help="Phase to jump to"),
    session_id: Optional[str] = typer.Option(None, "--session", "-s", help="Session ID to update"),
) -> None:
    """Jump to a specific pentest phase."""
    try:
        phase = Phase(phase_name.upper())
    except ValueError:
        console.print(f"[red]Unknown phase: {phase_name}[/red]")
        console.print(f"Available: {', '.join(p.value for p in Phase)}")
        raise typer.Exit(1)

    if session_id:
        config = load_config()
        mgr = SessionManager(config)
        try:
            session = mgr.load(session_id)
            session.current_phase = phase
            mgr.save(session)
            console.print(f"[green]Session {session_id} phase set to:[/green] {phase.value}")
        except FileNotFoundError:
            console.print(f"[red]Session not found: {session_id}[/red]")
            raise typer.Exit(1)
    else:
        console.print(f"[green]Jumping to phase:[/green] {phase.value}")
        console.print("[dim]Tip: use --session ID to persist to a session[/dim]")
