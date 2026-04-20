"""`saber start` — launch the SABER agent (Textual by default)."""

from __future__ import annotations

import asyncio
from typing import Optional

import typer
from rich.console import Console

from saber_cli.banner import print_banner

console = Console()


def start(
    target: Optional[str] = typer.Option(None, "--target", "-t", help="Target domain or URL"),
    mode: str = typer.Option("PENTEST", "--mode", "-m", help="Operation mode"),
    plain: bool = typer.Option(
        False,
        "--plain",
        help="Plain Rich REPL instead of the Textual full-screen UI",
    ),
    session_id: Optional[str] = typer.Option(None, "--resume", help="Resume session ID"),
    skip_compose: bool = typer.Option(
        False,
        "--skip-compose",
        help="Do not run docker compose up before starting (ignore docker.compose_auto_up)",
    ),
) -> None:
    """Start the SABER agent — Textual TUI by default."""
    print_banner()

    from saber.config import load_config

    config = load_config()
    if not skip_compose and config.docker.compose_auto_up:
        from saber_cli.runtime.compose_stack import ensure_compose_stack

        if not ensure_compose_stack(config, console.print):
            raise typer.Exit(1)
        console.print()

    if plain:
        asyncio.run(_start_plain(target, mode, session_id))
        return

    _launch_textual(target, mode, session_id)


def _launch_textual(target: str | None, mode: str, session_id: str | None) -> None:
    from saber_cli.tui.app import SaberApp

    SaberApp(target=target, mode=mode, session_id=session_id).run()


async def _start_plain(
    target: str | None, mode: str, session_id: str | None
) -> None:
    from saber_cli.runtime.bootstrap import build_saber_runtime
    from saber_cli.runtime.repl_handlers import handle_repl_meta_line

    def on_output(text: str) -> None:
        if text.startswith("[THINKING]"):
            console.print(f"[dim cyan]{text}[/dim cyan]")
        elif text.startswith("[ERROR]"):
            console.print(f"[bold red]{text}[/bold red]")
        elif text.startswith("[DONE]"):
            console.print(f"[bold green]{text}[/bold green]")
        else:
            console.print(f"[bright_white]{text}[/bright_white]")

    rt = build_saber_runtime(
        target=target,
        mode=mode,
        session_id=session_id,
        on_output=on_output,
    )
    session = rt.session
    session_mgr = rt.session_mgr
    controller = rt.controller

    if session_id:
        console.print(f"[green]Resumed session:[/green] {session.id}")
    else:
        console.print(f"[green]New session:[/green] {session.id}")

    console.print(f"[cyan]Target:[/cyan] {session.target or 'not set'}")
    console.print(f"[cyan]Mode:[/cyan] {session.mode}")
    console.print(f"[cyan]Phase:[/cyan] {session.current_phase.value}")
    console.print()

    def emit(text: str) -> None:
        console.print(f"[cyan]{text}[/cyan]")

    while True:
        try:
            user_input = console.input("[bold green]saber>[/bold green] ")
        except (KeyboardInterrupt, EOFError):
            console.print("\n[yellow]Session paused.[/yellow]")
            session_mgr.save(session)
            break

        meta = await handle_repl_meta_line(
            user_input.strip(),
            session,
            session_mgr,
            controller,
            emit,
        )

        if meta.clear_screen:
            console.clear()
        if meta.should_quit:
            break
        if meta.handled:
            continue

        line = user_input.strip()
        result = await controller.start_primary(line)
        console.print(
            f"\n[green]Completed {result.iterations} iterations, "
            f"{len(result.findings)} findings[/green]\n"
        )


# ---------------------------------------------------------------------------
# saber run <target> — autonomous pentest mode (v2.1)
# ---------------------------------------------------------------------------

def run(
    target: str = typer.Argument(..., help="Target domain or URL"),
    mode: str = typer.Option("stealth", "--mode", "-m", help="stealth or aggressive"),
    max_concurrency: int = typer.Option(5, "--max-concurrency", "-c", help="Max parallel workers"),
    max_tasks: int = typer.Option(500, "--max-tasks", help="Max total tasks"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output JSON report path"),
) -> None:
    """Launch SABER V2 autonomous pentest against a target."""
    print_banner()
    console.print(f"[bold cyan]SABER v2.1 — Autonomous Pentest Engine[/bold cyan]")
    console.print(f"[cyan]Target:[/cyan] {target}")
    console.print(f"[cyan]Mode:[/cyan] {mode}")
    console.print(f"[cyan]Concurrency:[/cyan] {max_concurrency}")
    console.print()

    from saber.agent.agent_v2 import AutonomousRunner, RunConfig

    rc = RunConfig(
        target=target,
        mode=mode,
        max_concurrency=max_concurrency,
        max_tasks=max_tasks,
        output_path=output,
    )

    try:
        asyncio.run(AutonomousRunner(rc).execute())
    except KeyboardInterrupt:
        console.print("\n[yellow]Pentest interrupted. Partial results may be available.[/yellow]")
    except Exception as e:
        console.print(f"\n[bold red]Error: {e}[/bold red]")
        raise typer.Exit(1)
