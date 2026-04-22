"""Main Textual TUI for SABER (https://github.com/textualize/textual)."""

from __future__ import annotations

import threading
from collections.abc import Iterable
from pathlib import Path

from textual.app import App, ComposeResult, SystemCommand
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Footer, Header, Input, RichLog, Static

from saber_cli.runtime.bootstrap import SaberRuntime, build_saber_runtime
from saber_cli.runtime.autonomous import AutonomousRunRequest, run_autonomous_in_session
from saber_cli.runtime.repl_handlers import handle_repl_meta_line
from saber.tools.sandbox import Sandbox
from saber_cli.tui.modals.file_explorer import FileExplorerModal
from saber_cli.tui.panels.checklist_panel import ChecklistPanel
from saber_cli.tui.panels.input_panel import InputPanel
from saber_cli.tui.panels.memory_panel import MemoryPanel
from saber_cli.tui.panels.output_panel import OutputPanel
from saber_cli.tui.panels.pentest_state_panel import PentestStatePanel
from saber_cli.tui.panels.workspace_panel import WorkspacePanel
from saber_cli.tui.theme import SABER_THEME


class SaberApp(App[None]):
    """SABER — autonomous penetration-testing operator console."""

    TITLE = "SABER"
    SUB_TITLE = "Autonomous AI Penetration Testing"
    ENABLE_COMMAND_PALETTE = True

    CSS = """
    Screen {
        background: $background;
    }
    Header {
        background: $panel;
        color: $primary;
        text-style: bold;
        border-bottom: wide $primary 30%;
    }
    Footer {
        background: $panel;
        border-top: wide $secondary 35%;
    }
    #main-area {
        height: 1fr;
        padding: 0 1;
    }
    #left-rail {
        width: 40;
        min-width: 34;
        height: 1fr;
        padding-right: 1;
    }
    #right-stack {
        width: 1fr;
        height: 1fr;
    }
    #bottom-panels {
        height: auto;
        max-height: 16;
        margin-top: 1;
    }
    #bottom-panels MemoryPanel {
        width: 1fr;
        margin-right: 1;
    }
    #bottom-panels ChecklistPanel {
        width: 1fr;
    }
    """

    BINDINGS = [
        ("ctrl+q", "quit", "Quit"),
        ("ctrl+l", "clear", "Clear log"),
        ("ctrl+s", "save_session", "Save session"),
        ("ctrl+r", "refresh_panels", "Refresh HUD"),
        ("ctrl+w", "open_file_explorer", "File Explorer"),
    ]

    def __init__(
        self,
        target: str | None = None,
        mode: str = "PENTEST",
        session_id: str | None = None,
    ) -> None:
        super().__init__()
        self.register_theme(SABER_THEME)
        self.theme = "saber"
        self._target = target
        self._mode = mode
        self._session_id = session_id
        self._runtime: SaberRuntime | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="main-area"):
            with Vertical(id="left-rail"):
                yield PentestStatePanel()
                yield WorkspacePanel()
            with Vertical(id="right-stack"):
                yield OutputPanel()
                with Horizontal(id="bottom-panels"):
                    yield MemoryPanel()
                    yield ChecklistPanel()
        yield InputPanel()
        yield Footer()

    def get_system_commands(self, screen: Screen) -> Iterable[SystemCommand]:
        yield from super().get_system_commands(screen)
        yield SystemCommand("Clear output", "Clear the agent log", self.action_clear)
        yield SystemCommand(
            "Save session",
            "Persist session to disk",
            self.action_save_session,
        )
        yield SystemCommand(
            "Refresh HUD",
            "Reload workspace tree and engagement state",
            self.action_refresh_panels,
        )
        yield SystemCommand(
            "File Explorer",
            "Browse and edit sandbox workspace files",
            self.action_open_file_explorer,
        )

    def _append_output(self, text: str) -> None:
        try:
            self.query_one(OutputPanel).write(text)
        except Exception:
            pass

    def _workspace_path(self) -> Path | None:
        if not self._runtime:
            return None
        return self._runtime.session_mgr.base_dir / self._runtime.session.id

    def _refresh_dashboard(self) -> None:
        if not self._runtime:
            return
        rt = self._runtime
        s = rt.session
        agents = len(rt.controller.list_agents())
        try:
            self.query_one(PentestStatePanel).update_from_session(s, agents)
        except Exception:
            pass
        try:
            self.query_one(WorkspacePanel).refresh_listing(self._workspace_path())
        except Exception:
            pass

    def _tick_dashboard(self) -> None:
        self._refresh_dashboard()

    def _seed_aux_panels(self) -> None:
        mem = self.query_one(MemoryPanel).query_one("#memory-log", RichLog)
        mem.clear()
        mem.write(
            "[dim]Short-lived context from the agent (tools, system primers) "
            "will stream here when wired to the controller.[/dim]"
        )
        cl = self.query_one(ChecklistPanel).query_one("#checklist-log", RichLog)
        cl.clear()
        cl.write(
            "[dim]Use[/dim] [bold]saber checklist[/bold] [dim]in another terminal "
            "to author checklist items — status sync is on the roadmap.[/dim]"
        )

    async def on_mount(self) -> None:
        output = self.query_one(OutputPanel)
        output.write("[bold green]SABER[/bold green] — operator console ready.")
        output.write(
            "[dim]Ctrl+P[/dim] command palette · [dim]Ctrl+R[/dim] refresh HUD · "
            "[dim]Ctrl+L[/dim] clear log · [dim]Ctrl+Q[/dim] quit\n"
        )
        output.write(
            "[dim]Autonomous in-session:[/dim] "
            "[bold]autonomous [target] --mode stealth|aggressive[/bold]\n"
        )

        self._seed_aux_panels()
        self.set_interval(4.0, self._tick_dashboard)

        await self._init_session()

    async def _init_session(self) -> None:
        output = self.query_one(OutputPanel)

        def on_output(text: str) -> None:
            app_tid = getattr(self, "_thread_id", 0) or 0
            if app_tid and threading.get_ident() != app_tid:
                self.call_from_thread(self._append_output, text)
            else:
                self._append_output(text)

        try:
            self._runtime = build_saber_runtime(
                target=self._target,
                mode=self._mode,
                session_id=self._session_id,
                on_output=on_output,
            )
        except Exception as exc:
            output.write(f"[bold red]Session bootstrap failed: {exc}[/bold red]")
            try:
                self.query_one(PentestStatePanel).query_one("#ps-body", Static).update(
                    f"[red]Could not start session: {exc}[/red]"
                )
            except Exception:
                pass
            return

        sid = self._runtime.session.id
        output.write(
            f"[dim]Session[/dim] [cyan]{sid[:16]}[/cyan]…  "
            f"[dim]Target[/dim] [green]{self._runtime.session.target or '—'}[/green]"
        )
        self._refresh_dashboard()

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "command-input":
            return

        command = event.value.strip()
        event.input.value = ""

        if not command or not self._runtime:
            return

        output = self.query_one(OutputPanel)
        output.write(f"[bold green]›[/bold green] {command}")

        meta = await handle_repl_meta_line(
            command,
            self._runtime.session,
            self._runtime.session_mgr,
            self._runtime.controller,
            output.write,
        )

        if meta.clear_screen:
            output.clear_output()
        if meta.should_quit:
            self.exit()
            return
        if meta.autonomous_request is not None:
            self.run_worker(
                self._run_autonomous_job(meta.autonomous_request),
                name="autonomous",
                group="agent",
                exclusive=True,
                exit_on_error=False,
            )
            return
        if meta.handled:
            self._refresh_dashboard()
            return

        self.run_worker(
            self._run_agent_job(command),
            name="agent",
            group="agent",
            exclusive=True,
            exit_on_error=False,
        )

    async def _run_agent_job(self, command: str) -> None:
        output = self.query_one(OutputPanel)
        if not self._runtime:
            return
        try:
            result = await self._runtime.controller.start_primary(command)
            output.write(
                f"\n[green]Run complete — {result.iterations} iteration(s), "
                f"{len(result.findings)} finding(s).[/green]\n"
            )
            self._refresh_dashboard()
        except Exception as exc:
            output.write(f"[bold red]Error: {exc}[/bold red]")

    async def _run_autonomous_job(self, request: AutonomousRunRequest) -> None:
        output = self.query_one(OutputPanel)
        if not self._runtime:
            return

        try:
            await run_autonomous_in_session(
                request,
                session=self._runtime.session,
                session_mgr=self._runtime.session_mgr,
                emit=output.write,
            )
            self._refresh_dashboard()
        except Exception as exc:
            output.write(f"[bold red]Autonomous error: {exc}[/bold red]")

    def action_clear(self) -> None:
        self.query_one(OutputPanel).clear_output()

    def action_save_session(self) -> None:
        out = self.query_one(OutputPanel)
        if self._runtime:
            self._runtime.session_mgr.save(self._runtime.session)
            out.write("[yellow]Session saved to disk.[/yellow]")
        else:
            out.write("[red]No active session.[/red]")

    def action_refresh_panels(self) -> None:
        self._refresh_dashboard()

    def action_open_file_explorer(self) -> None:
        if not self._runtime:
            self.query_one(OutputPanel).write(
                "[red]No workspace available — start a session first.[/red]"
            )
            return
        sandbox = Sandbox(self._runtime.config, self._runtime.session.id)
        sandbox.initialize()
        self.push_screen(FileExplorerModal(sandbox))
