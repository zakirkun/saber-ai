"""`saber tools` — browse and execute tool metadata from SABER registries."""

from __future__ import annotations

import re
import subprocess
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from saber.config import load_config
from saber.knowledge.store import KnowledgeStore
from saber.tools.toolkit import ToolDef, ToolRegistry

tools_app = typer.Typer()
console = Console()


def _build_registry() -> ToolRegistry:
    config = load_config()
    knowledge = KnowledgeStore(enabled=config.knowledge.enabled)
    registry = ToolRegistry()
    registry.merge_from_tools_meta(knowledge)
    registry.merge_from_hackingtool_catalog()
    return registry


def _status_icon(installed: bool) -> str:
    return "[green]yes[/green]" if installed else "[dim]no[/dim]"


def _tool_label(tool: ToolDef) -> str:
    return tool.display_name or tool.name


def _run_shell(command: str, *, dry_run: bool) -> int:
    console.print(f"[cyan]$ {command}[/cyan]")
    if dry_run:
        return 0
    proc = subprocess.run(command, shell=True, check=False)
    return int(proc.returncode)


def _derive_update_commands(tool: ToolDef) -> list[str]:
    out: list[str] = []
    clone_re = re.compile(r"git\s+clone\s+(\S+)(?:\s+(\S+))?", re.IGNORECASE)
    for raw in tool.install_commands:
        match = clone_re.search(raw)
        if not match:
            continue

        url = match.group(1)
        target = (match.group(2) or "").strip("\"'")
        if not target:
            target = url.rstrip("/").rsplit("/", 1)[-1]
            if target.endswith(".git"):
                target = target[:-4]

        if target:
            out.append(f'git -C "{target}" pull --ff-only')

    if out:
        return out
    return list(tool.install_commands)


@tools_app.command("list")
def tools_list(
    category: Optional[str] = typer.Option(None, "--category", "-c", help="Filter by category"),
    source: Optional[str] = typer.Option(None, "--source", "-s", help="Filter by source"),
    installed_only: bool = typer.Option(False, "--installed", help="Show only installed tools"),
    limit: int = typer.Option(150, "--limit", "-n", min=1, help="Max rows to display"),
) -> None:
    """List tool metadata loaded in SABER."""
    registry = _build_registry()
    availability = registry.check_availability()
    tools = registry.list_all()

    if category:
        c = category.lower()
        tools = [t for t in tools if c in (t.category or "").lower()]

    if source:
        s = source.lower()
        tools = [t for t in tools if s in (t.source or "").lower()]

    if installed_only:
        tools = [t for t in tools if availability.get(t.name, False)]

    tools.sort(key=lambda t: t.name)
    shown = tools[:limit]

    table = Table(title=f"Tools ({len(shown)} of {len(tools)})")
    table.add_column("Name", style="cyan")
    table.add_column("Installed", justify="center")
    table.add_column("Category")
    table.add_column("Source")
    table.add_column("Install", justify="center")
    table.add_column("Run", justify="center")

    for tool in shown:
        table.add_row(
            tool.name,
            _status_icon(availability.get(tool.name, False)),
            tool.category or "-",
            tool.source or "-",
            str(len(tool.install_commands)),
            str(len(tool.run_commands)),
        )

    console.print(table)


@tools_app.command("search")
def tools_search(
    query: str = typer.Argument(..., help="Search by name/description/category"),
    limit: int = typer.Option(50, "--limit", "-n", min=1),
) -> None:
    """Search tools by keyword."""
    registry = _build_registry()
    availability = registry.check_availability()
    matched = registry.search(query)
    matched.sort(key=lambda t: t.name)
    shown = matched[:limit]

    table = Table(title=f"Search: {query} ({len(shown)} of {len(matched)})")
    table.add_column("Name", style="cyan")
    table.add_column("Installed", justify="center")
    table.add_column("Category")
    table.add_column("Description")

    for tool in shown:
        desc = (tool.description or "").strip().replace("\n", " ")
        table.add_row(
            tool.name,
            _status_icon(availability.get(tool.name, False)),
            tool.category or "-",
            desc[:90] + ("..." if len(desc) > 90 else ""),
        )

    console.print(table)


@tools_app.command("show")
def tools_show(tool_name: str = typer.Argument(..., help="Tool name")) -> None:
    """Show full metadata for one tool."""
    registry = _build_registry()
    tool = registry.get(tool_name)
    if not tool:
        console.print(f"[red]Unknown tool:[/red] {tool_name}")
        raise typer.Exit(1)

    lines: list[str] = []
    lines.append(f"[bold]Name:[/bold] {tool.name}")
    lines.append(f"[bold]Label:[/bold] {_tool_label(tool)}")
    lines.append(f"[bold]Source:[/bold] {tool.source or '-'}")
    lines.append(f"[bold]Category:[/bold] {tool.category or '-'}")
    lines.append(f"[bold]Command:[/bold] {tool.command or '-'}")
    if tool.project_url:
        lines.append(f"[bold]Project:[/bold] {tool.project_url}")
    if tool.description:
        lines.append(f"[bold]Description:[/bold] {tool.description}")

    if tool.tags:
        lines.append(f"[bold]Tags:[/bold] {', '.join(tool.tags)}")

    reqs = []
    if tool.requires_root:
        reqs.append("root")
    if tool.requires_go:
        reqs.append("go")
    if tool.requires_ruby:
        reqs.append("ruby")
    if tool.requires_java:
        reqs.append("java")
    if tool.requires_docker:
        reqs.append("docker")
    if reqs:
        lines.append(f"[bold]Requirements:[/bold] {', '.join(reqs)}")

    if tool.supported_os:
        lines.append(f"[bold]Supported OS:[/bold] {', '.join(tool.supported_os)}")

    if tool.install_commands:
        lines.append("[bold]Install commands:[/bold]")
        for i, cmd in enumerate(tool.install_commands, start=1):
            lines.append(f"  {i}. {cmd}")

    if tool.run_commands:
        lines.append("[bold]Run commands:[/bold]")
        for i, cmd in enumerate(tool.run_commands, start=1):
            lines.append(f"  {i}. {cmd}")

    console.print(Panel("\n".join(lines), title=f"Tool: {tool.name}", border_style="cyan"))


@tools_app.command("install")
def tools_install(
    tool_name: str = typer.Argument(..., help="Tool name"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print commands without executing"),
    continue_on_error: bool = typer.Option(False, "--continue-on-error"),
) -> None:
    """Install a tool (executes install commands by default)."""
    registry = _build_registry()
    tool = registry.get(tool_name)
    if not tool:
        console.print(f"[red]Unknown tool:[/red] {tool_name}")
        raise typer.Exit(1)

    if not tool.install_commands:
        console.print(f"[yellow]No install commands defined for {tool.name}.[/yellow]")
        raise typer.Exit(1)

    console.print(f"[bold]Installing {_tool_label(tool)}[/bold]")
    failures = 0
    for cmd in tool.install_commands:
        code = _run_shell(cmd, dry_run=dry_run)
        if code != 0:
            failures += 1
            console.print(f"[red]Command failed ({code}):[/red] {cmd}")
            if not continue_on_error:
                raise typer.Exit(code)

    if failures == 0:
        console.print("[green]Install sequence completed.[/green]")
    else:
        console.print(f"[yellow]Install finished with {failures} failed command(s).[/yellow]")


@tools_app.command("run")
def tools_run(
    tool_name: str = typer.Argument(..., help="Tool name"),
    index: int = typer.Option(1, "--index", "-i", min=1, help="Run-command index (1-based)"),
    extra_args: str = typer.Option("", "--args", help="Extra args appended to the command"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print command without executing"),
) -> None:
    """Run a tool command (executes by default)."""
    registry = _build_registry()
    tool = registry.get(tool_name)
    if not tool:
        console.print(f"[red]Unknown tool:[/red] {tool_name}")
        raise typer.Exit(1)

    base_command = ""
    if tool.run_commands:
        if index > len(tool.run_commands):
            console.print(
                f"[red]Invalid index {index}. Tool has {len(tool.run_commands)} run command(s).[/red]"
            )
            raise typer.Exit(1)
        base_command = tool.run_commands[index - 1]
    else:
        base_command = tool.command

    if not base_command:
        console.print(f"[yellow]No runnable command available for {tool.name}.[/yellow]")
        raise typer.Exit(1)

    command = f"{base_command} {extra_args}".strip() if extra_args else base_command
    code = _run_shell(command, dry_run=dry_run)
    if code != 0:
        raise typer.Exit(code)


@tools_app.command("update")
def tools_update(
    tool_name: str = typer.Argument(..., help="Tool name"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print commands without executing"),
    continue_on_error: bool = typer.Option(False, "--continue-on-error"),
) -> None:
    """Update a tool (git pull when possible, else re-run install commands)."""
    registry = _build_registry()
    tool = registry.get(tool_name)
    if not tool:
        console.print(f"[red]Unknown tool:[/red] {tool_name}")
        raise typer.Exit(1)

    commands = _derive_update_commands(tool)
    if not commands:
        console.print(f"[yellow]No update path for {tool.name}.[/yellow]")
        raise typer.Exit(1)

    console.print(f"[bold]Updating {_tool_label(tool)}[/bold]")
    failures = 0
    for cmd in commands:
        code = _run_shell(cmd, dry_run=dry_run)
        if code != 0:
            failures += 1
            console.print(f"[red]Command failed ({code}):[/red] {cmd}")
            if not continue_on_error:
                raise typer.Exit(code)

    if failures == 0:
        console.print("[green]Update sequence completed.[/green]")
    else:
        console.print(f"[yellow]Update finished with {failures} failed command(s).[/yellow]")
