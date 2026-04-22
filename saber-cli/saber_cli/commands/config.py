"""`saber config` — get, set, show, and interactive wizard."""

from __future__ import annotations

import getpass
import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.syntax import Syntax
from rich.table import Table

from saber.config import CONFIG_PATH, get_nested, load_config, save_config, set_nested

config_app = typer.Typer()
console = Console()

_PROVIDER_LABELS: dict[str, str] = {
    "anthropic": "Anthropic (Claude)",
    "openai": "OpenAI",
    "groq": "Groq",
    "ollama": "Ollama (local)",
    "xai": "xAI (Grok)",
    "gemini": "Google Gemini",
}
_NEEDS_API_KEY = frozenset({"anthropic", "openai", "groq", "xai", "gemini"})


@config_app.command("show")
def config_show() -> None:
    """Show the full configuration."""
    config = load_config()
    json_str = config.model_dump_json(indent=2)
    syntax = Syntax(json_str, "json", theme="monokai", line_numbers=True)
    console.print(syntax)


@config_app.command("get")
def config_get(key: str = typer.Argument(..., help="Dotted config key (e.g. ai.primary)")) -> None:
    """Get a configuration value."""
    config = load_config()
    try:
        value = get_nested(config, key)
        console.print(f"[cyan]{key}[/cyan] = {value}")
    except (KeyError, AttributeError):
        console.print(f"[red]Key not found: {key}[/red]")
        raise typer.Exit(1)


@config_app.command("set")
def config_set(
    key: str = typer.Argument(..., help="Dotted config key"),
    value: str = typer.Argument(..., help="Value to set"),
) -> None:
    """Set a configuration value."""
    config = load_config()
    try:
        current = get_nested(config, key)
        if isinstance(current, bool):
            typed_value = value.lower() in ("true", "1", "yes")
        elif isinstance(current, int):
            typed_value = int(value)
        elif isinstance(current, float):
            typed_value = float(value)
        else:
            typed_value = value

        set_nested(config, key, typed_value)
        save_config(config)
        console.print(f"[green]{key}[/green] = {typed_value}")
    except (KeyError, AttributeError):
        console.print(f"[red]Key not found: {key}[/red]")
        raise typer.Exit(1)


def _prompt_api_key(label: str, existing_set: bool) -> str:
    hint = " (empty = keep current)" if existing_set else " (empty = skip)"
    console.print(f"\n[dim]{label}{hint}[/dim]")
    try:
        value = getpass.getpass("  API key: ").strip()
    except (EOFError, KeyboardInterrupt):
        return ""
    return value


@config_app.command("wizard")
def config_wizard(
    quick: bool = typer.Option(
        False, "--quick", "-q", help="Primary AI provider + main API key only"
    ),
) -> None:
    """Run the interactive configuration wizard (~/.saber/config.json)."""
    console.print(
        Panel.fit(
            "[bold cyan]SABER — Configuration wizard[/bold cyan]\n"
            f"File: [yellow]{CONFIG_PATH}[/yellow]\n"
            "Step through each section; Enter keeps the current value.",
            border_style="cyan",
        )
    )

    config = load_config()

    console.print("\n[bold]1. Primary AI provider[/bold]")
    for idx, (pid, label) in enumerate(_PROVIDER_LABELS.items(), 1):
        mark = " *" if config.ai.primary == pid else ""
        console.print(f"  {idx}. {label}{mark}")
    choice = IntPrompt.ask(
        "Choose a number",
        default=list(_PROVIDER_LABELS.keys()).index(config.ai.primary) + 1
        if config.ai.primary in _PROVIDER_LABELS
        else 1,
    )
    keys_list = list(_PROVIDER_LABELS.keys())
    if 1 <= choice <= len(keys_list):
        primary = keys_list[choice - 1]
        config.ai.primary = primary
        console.print(f"[green]Primary:[/green] {primary}")

    if quick:
        config.ai.thinking_provider = config.ai.primary

    if not quick:
        console.print("\n[bold]2. Thinking provider[/bold]")
        if Confirm.ask(
            "Use the same provider for extended thinking?",
            default=config.ai.thinking_provider == config.ai.primary,
        ):
            config.ai.thinking_provider = config.ai.primary
        else:
            for idx, (_pid, label) in enumerate(_PROVIDER_LABELS.items(), 1):
                console.print(f"  {idx}. {label}")
            t_default = (
                keys_list.index(config.ai.thinking_provider) + 1
                if config.ai.thinking_provider in keys_list
                else 1
            )
            tc = IntPrompt.ask("Choose thinking provider", default=t_default)
            if 1 <= tc <= len(keys_list):
                config.ai.thinking_provider = keys_list[tc - 1]

    console.print("\n[bold]API keys[/bold] [dim](hidden while typing)[/dim]")

    prov = config.ai.providers
    if config.ai.primary in _NEEDS_API_KEY:
        field = f"ai.providers.{config.ai.primary}.api_key"
        cur = getattr(prov, config.ai.primary).api_key
        key = _prompt_api_key(f"Primary ({config.ai.primary})", bool(cur))
        if key:
            set_nested(config, field, key)

    if not quick:
        if Confirm.ask("Set API keys for other providers too?", default=False):
            for name in _NEEDS_API_KEY:
                if name == config.ai.primary:
                    continue
                cur = getattr(prov, name).api_key
                key = _prompt_api_key(name, bool(cur))
                if key:
                    set_nested(config, f"ai.providers.{name}.api_key", key)

    if config.ai.primary == "ollama" or (
        not quick and Confirm.ask("Configure Ollama (URL/model)?", default=False)
    ):
        url = Prompt.ask("Ollama URL", default=prov.ollama.url)
        model = Prompt.ask("Ollama model", default=prov.ollama.model)
        prov.ollama.url = url.strip()
        prov.ollama.model = model.strip()

    if not quick:
        console.print("\n[bold]3. Execution Environment[/bold]")
        executor_type = Prompt.ask(
            "Where should tools be executed? (container/host)",
            choices=["container", "host"],
            default=config.executor.type,
        )
        config.executor.type = executor_type

        if executor_type == "container":
            console.print("\n[bold]Docker sandbox settings[/bold]")
            config.docker.kali_image = Prompt.ask(
                "Kali image",
                default=config.docker.kali_image,
            ).strip()
            config.docker.container_name = Prompt.ask(
                "Container name",
                default=config.docker.container_name,
            ).strip()
            config.docker.command_timeout = IntPrompt.ask(
                "Command timeout (seconds)",
                default=config.docker.command_timeout,
            )
        else:
            console.print("\n[dim]Skipping Docker settings (Host mode selected)[/dim]")
            config.executor.safe_mode = Confirm.ask(
                "Enable Security Guardlines (Recommended for Host mode)?",
                default=config.executor.safe_mode,
            )

        console.print("\n[bold]4. Workspace[/bold]")
        config.workspace.base_dir = Prompt.ask(
            "Workspace directory",
            default=config.workspace.base_dir,
        ).strip()

        console.print("\n[bold]5. Agent[/bold]")
        config.agent.max_iterations = IntPrompt.ask(
            "Max iterations per session",
            default=config.agent.max_iterations,
        )
        config.agent.allow_destructive = Confirm.ask(
            "Allow destructive actions (use with care)?",
            default=config.agent.allow_destructive,
        )
        config.agent.deep_think_enabled = Confirm.ask(
            "Enable deep-thinking in RECON/ANALYZE?",
            default=config.agent.deep_think_enabled,
        )
        if config.agent.deep_think_enabled:
            config.agent.deep_think_interval = max(
                1,
                IntPrompt.ask(
                    "Deep-thinking interval (iterations)",
                    default=config.agent.deep_think_interval,
                ),
            )

        config.agent.research_enabled = Confirm.ask(
            "Enable SearXNG research in RECON/ANALYZE?",
            default=config.agent.research_enabled,
        )
        if config.agent.research_enabled:
            config.agent.research_interval = max(
                1,
                IntPrompt.ask(
                    "Research interval (iterations)",
                    default=config.agent.research_interval,
                ),
            )
            config.agent.research_top_k = max(
                1,
                min(
                    10,
                    IntPrompt.ask(
                        "Research top results (1-10)",
                        default=config.agent.research_top_k,
                    ),
                ),
            )

        console.print("\n[bold]6. Knowledge & prompts[/bold]")
        config.knowledge.enabled = Confirm.ask(
            "Enable knowledge injection (AIRecon JSON)?",
            default=config.knowledge.enabled,
        )
        config.knowledge.max_context_chars = IntPrompt.ask(
            "Max knowledge context characters",
            default=config.knowledge.max_context_chars,
        )
        config.prompts.use_airecon_knowledge = Confirm.ask(
            "Use knowledge in AI prompts?",
            default=config.prompts.use_airecon_knowledge,
        )
        config.prompts.inject_phase_prompts = Confirm.ask(
            "Inject per-phase prompts (recon/analysis/...)?",
            default=config.prompts.inject_phase_prompts,
        )

        if Confirm.ask("Customize AI fallback chain?", default=False):
            console.print(
                "[dim]Example: anthropic,openai,groq,ollama (comma-separated)[/dim]"
            )
            raw = Prompt.ask(
                "Fallback chain",
                default=",".join(config.ai.fallback_chain),
            )
            parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
            if parts:
                config.ai.fallback_chain = parts

    console.print("\n[bold]Summary[/bold]")
    table = Table(show_header=False, box=None)
    table.add_column("Key", style="cyan")
    table.add_column("Value")
    table.add_row("ai.primary", config.ai.primary)
    table.add_row("ai.thinking_provider", config.ai.thinking_provider)
    table.add_row("executor.type", config.executor.type)
    table.add_row("docker.container_name", config.docker.container_name)
    if not quick:
        table.add_row("workspace.base_dir", config.workspace.base_dir)
        table.add_row("agent.max_iterations", str(config.agent.max_iterations))
        table.add_row("agent.deep_think_enabled", str(config.agent.deep_think_enabled))
        if config.agent.deep_think_enabled:
            table.add_row("agent.deep_think_interval", str(config.agent.deep_think_interval))
        table.add_row("agent.research_enabled", str(config.agent.research_enabled))
        if config.agent.research_enabled:
            table.add_row("agent.research_interval", str(config.agent.research_interval))
            table.add_row("agent.research_top_k", str(config.agent.research_top_k))
        table.add_row("knowledge.enabled", str(config.knowledge.enabled))
    console.print(table)

    if not Confirm.ask("\nSave to config.json?", default=True):
        console.print("[yellow]Cancelled.[/yellow]")
        raise typer.Exit(0)

    save_config(config)
    console.print(f"\n[green]Saved:[/green] {CONFIG_PATH}")
    console.print(
        "[dim]Tip: [cyan]saber config show[/cyan] for full config; "
        "set another key: [cyan]saber config set ai.providers.openai.api_key ...[/cyan][/dim]"
    )
