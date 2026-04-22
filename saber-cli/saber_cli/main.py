"""Entry point: `saber` CLI command — registers all subcommands."""

from __future__ import annotations

import typer
from rich.console import Console

from saber_cli.banner import print_banner
from saber_cli.commands.agent import agent_app
from saber_cli.commands.checklist import checklist_app
from saber_cli.commands.config import config_app
from saber_cli.commands.mode import mode_app
from saber_cli.commands.phase import phase_app
from saber_cli.commands.session import session_app
from saber_cli.commands.start import start
from saber_cli.commands.tools import tools_app
from saber_cli.commands.workspace import workspace_app

_main_console = Console()

app = typer.Typer(
    name="saber",
    help="SABER — Autonomous AI Penetration Testing Agent",
    no_args_is_help=True,
    rich_markup_mode="rich",
)

app.command("start")(start)
app.add_typer(session_app, name="session", help="Manage sessions")
app.add_typer(mode_app, name="mode", help="Operation modes")
app.add_typer(phase_app, name="phase", help="Pentest phases")
app.add_typer(agent_app, name="agent", help="Agent management")
app.add_typer(checklist_app, name="checklist", help="Pre-pentest checklists")
app.add_typer(workspace_app, name="workspace", help="Workspace management")
app.add_typer(config_app, name="config", help="Configuration")
app.add_typer(tools_app, name="tools", help="Tool catalog and execution")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show version and exit.",
        is_eager=True,
    ),
) -> None:
    if version:
        from saber_cli import __version__ as cli_version

        typer.echo(f"saber {cli_version}")
        raise typer.Exit(0)
    if ctx.invoked_subcommand is None:
        print_banner()
        _main_console.print(
            "[dim]Primary UI is Textual — run[/dim] [bold green]saber start[/bold green] "
            "[dim](use[/dim] [bold]saber start --plain[/bold] [dim]for a simple REPL).[/dim]"
        )
        _main_console.print(
            "[dim]Autonomous in-session:[/dim] "
            "[bold]autonomous [target] --mode stealth|aggressive[/bold]"
        )
        _main_console.print(
            "[dim]Subcommands:[/dim] session, mode, phase, agent, checklist, workspace, "
            "config, tools.\n"
        )


if __name__ == "__main__":
    app()
