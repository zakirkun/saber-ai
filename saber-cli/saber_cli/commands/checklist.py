"""`saber checklist` — generate and show pre-pentest checklists."""

from __future__ import annotations

import asyncio
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

checklist_app = typer.Typer()
console = Console()


@checklist_app.command("generate")
def checklist_generate(
    target: str = typer.Option(..., "--target", "-t", help="Target domain/URL"),
    mode: str = typer.Option("PENTEST", "--mode", "-m", help="Operation mode"),
) -> None:
    """Generate a pre-pentest checklist."""
    asyncio.run(_generate(target, mode))


async def _generate(target: str, mode: str) -> None:
    from saber.ai.router import AIRouter
    from saber.checklist.generator import ChecklistGenerator
    from saber.config import load_config

    config = load_config()
    router = AIRouter(config)
    generator = ChecklistGenerator(router)

    console.print(f"[cyan]Generating checklist for {target} ({mode})...[/cyan]")
    checklist = await generator.generate(target, mode)

    table = Table(title=f"Pre-Pentest Checklist — {target}")
    table.add_column("#", justify="right", width=4)
    table.add_column("Category", style="cyan")
    table.add_column("Item")
    table.add_column("Status", justify="center")

    for i, item in enumerate(checklist.items, 1):
        status_style = "green" if item.status == "passed" else "yellow"
        table.add_row(str(i), item.category, item.description, f"[{status_style}]{item.status}[/{status_style}]")

    console.print(table)


@checklist_app.command("show")
def checklist_show() -> None:
    """Show the current session's checklist."""
    console.print("[dim]No active checklist. Generate one with: saber checklist generate[/dim]")
