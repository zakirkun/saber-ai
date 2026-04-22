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
    from saber_cli.runtime.autonomous import run_autonomous_in_session
    from saber_cli.runtime.bootstrap import build_saber_runtime
    from saber_cli.runtime.repl_handlers import handle_repl_meta_line

    def on_output(text: str) -> None:
        if text.startswith("[THINKING]"):
            console.print(f"[dim cyan]{text}[/dim cyan]")
        elif text.startswith("[PLAN]"):
            console.print(f"[bold magenta]{text}[/bold magenta]")
        elif text.startswith("[DEEP-THINK]"):
            console.print(f"[magenta]{text}[/magenta]")
        elif text.startswith("[RESEARCH]"):
            console.print(f"[blue]{text}[/blue]")
        elif text.startswith("[AUTO]"):
            console.print(f"[bold yellow]{text}[/bold yellow]")
        elif text.startswith("[CMD]"):
            console.print(f"[bold cyan]{text}[/bold cyan]")
        elif text.startswith("[OUT]"):
            console.print(f"[white]{text}[/white]")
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
    console.print(
        "[dim]Tip:[/dim] run autonomous in-session with "
        "[bold]autonomous [target] --mode stealth|aggressive[/bold]"
    )
    console.print()

    def emit(text: str) -> None:
        if text.startswith("["):
            on_output(text)
            return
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
        if meta.autonomous_request is not None:
            await run_autonomous_in_session(
                meta.autonomous_request,
                session=session,
                session_mgr=session_mgr,
                emit=on_output,
            )
            continue
        if meta.handled:
            continue

        line = user_input.strip()
        result = await controller.start_primary(line)
        console.print(
            f"\n[green]Completed {result.iterations} iterations, "
            f"{len(result.findings)} findings[/green]\n"
        )
