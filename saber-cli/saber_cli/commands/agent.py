"""`saber agent` — spawn, list, and kill agents."""

from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console

agent_app = typer.Typer()
console = Console()


@agent_app.command("spawn")
def agent_spawn(
    role: str = typer.Argument(..., help="Agent role (e.g. xss_specialist)"),
    target: Optional[str] = typer.Option(None, "--target", "-t", help="Target URL"),
) -> None:
    """Spawn a specialist agent."""
    console.print(f"[green]Spawning agent:[/green] {role}" + (f" on {target}" if target else ""))
    console.print("[dim]Use the interactive TUI for full agent management.[/dim]")


@agent_app.command("list")
def agent_list() -> None:
    """List running agents."""
    console.print("[dim]No active agents. Start a session first.[/dim]")


@agent_app.command("kill")
def agent_kill(agent_id: str = typer.Argument(..., help="Agent ID to kill")) -> None:
    """Kill a running agent."""
    console.print(f"[yellow]Killing agent:[/yellow] {agent_id}")
