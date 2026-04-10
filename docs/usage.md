# Usage Guide

A step-by-step guide to installing, configuring, and running SABER.

## Prerequisites

| Requirement      | Minimum Version | Notes                                         |
|------------------|-----------------|-----------------------------------------------|
| Python           | 3.12            | 3.14 is supported                             |
| Poetry           | 1.8             | Dependency manager for both packages           |
| Docker Engine    | 24              | Powers the Kali sandbox and companion services |
| Docker Compose   | v2              | Plugin (`docker compose`) or standalone binary |

## Installation

```bash
# Clone the repository
git clone https://github.com/zakirkun/saber-ai.git
cd saber-ai

# Install the core engine
cd saber-core && poetry install && cd ..

# Install the CLI / TUI front-end
cd saber-cli && poetry install && cd ..
```

## Updating dependencies/tools

Use the same Poetry patterns across SABER docs and workflows:

```bash
# Update all dependencies for one package
cd saber-core
poetry update

# Update a specific dependency for one package
poetry update pydantic

# Switch to the CLI package and do the same
cd ../saber-cli
poetry update
poetry update textual typer
```

For running commands inside managed environments, prefer `poetry run ...`:

```bash
# Run CLI commands from the saber-cli environment
cd saber-cli
poetry run saber start --target example.com --mode PENTEST

# Run Python/test commands from the package environment
cd ../saber-core
poetry run pytest tests/ -q
```

> **Tip:** Both packages share a virtual environment when Poetry is configured
> with `virtualenvs.in-project = true`. If you prefer a single environment,
> create one at the repository root and point both packages to it.

## First-Run Configuration

Run the interactive wizard to set your AI provider, API keys, and Docker
preferences:

```bash
poetry run saber config wizard
```

For a minimal setup (provider + API key only):

```bash
poetry run saber config wizard --quick
```

The wizard writes `~/.saber/config.json`. You can also edit values directly:

```bash
poetry run saber config set ai.primary anthropic
poetry run saber config set ai.providers.anthropic.api_key sk-ant-…
poetry run saber config show
```

### Configuration Sections

| Section     | Key Fields                                                         |
|-------------|--------------------------------------------------------------------|
| `ai`        | `primary`, `thinking_provider`, `fallback_chain`, `providers.*`    |
| `docker`    | `kali_image`, `auto_build`, `compose_auto_up`, `command_timeout`   |
| `agent`     | `max_iterations`, `reflection_interval`, `repeat_tool_limit`       |
| `knowledge` | `enabled`, `max_context_chars`                                     |
| `prompts`   | `profile`, `use_airecon_knowledge`, `inject_phase_prompts`         |
| `browser`   | `headless`, `stealth`, `proxy`, `timeout`                          |
| `workspace` | `base_dir`, `auto_screenshot`, `save_raw_output`                   |
| `report`    | `default_format`, `include_screenshots`, `cvss_scoring`            |

## Building the Docker Stack

The first time you run SABER, the Kali sandbox image must be built:

```bash
cd docker
docker compose build kali-sandbox
```

> This step may take 30–60 minutes depending on your connection speed; the image
> installs 100+ offensive tools from Kali repositories, Go modules, Python
> packages (pipx), npm packages, and pre-compiled binaries.

Once built, `saber start` will automatically run `docker compose up -d` if any
services are not running. To bypass this behaviour:

```bash
poetry run saber start --skip-compose
```

## Starting SABER

### Textual TUI (Default)

```bash
poetry run saber start --target example.com
poetry run saber start --target example.com --mode RED_TEAM
poetry run saber start --resume <SESSION_ID>
```

The TUI opens a full-screen interface with:
- **Engagement state** — session, scope, phase, iteration, recent findings.
- **Sandbox workspace** — live file tree of the session working directory.
- **Agent output stream** — real-time tool results and AI responses.
- **Context buffer** and **checklist** side panels.
- **Command palette** — press `Ctrl+P` for system commands.

### Plain REPL

```bash
poetry run saber start --target example.com --plain
```

Provides a line-by-line Rich console without full-screen rendering. Ideal for SSH
sessions, CI pipelines, or terminal emulators with limited capabilities.

### Meta-Commands (TUI and REPL)

Inside either interface you can type local commands:

| Command                      | Effect                                    |
|------------------------------|-------------------------------------------|
| `target https://example.com` | Set the engagement target                 |
| `mode RED_TEAM`              | Switch operation mode                     |
| `status`                     | Print session summary                     |
| `spawn xss on https://…`    | Spawn a specialist sub-agent              |
| `agents`                     | List running agents                       |
| `kill <ID>` / `kill all`     | Terminate agents                          |
| `clear`                      | Clear the output log                      |
| `exit` / `quit` / `q`       | Save session and exit                     |

Anything that does not match a meta-command is sent to the agent as a
natural-language objective.

## Administrative Subcommands

These commands work outside the interactive session:

```bash
# Sessions
poetry run saber session list
poetry run saber session resume <ID>
poetry run saber session delete <ID>

# Modes and phases
poetry run saber mode list
poetry run saber mode set BUG_BOUNTY
poetry run saber phase list
poetry run saber phase jump EXPLOIT

# Workspace
poetry run saber workspace list
poetry run saber workspace open <SESSION_ID>

# Checklist
poetry run saber checklist generate --target example.com

# Configuration
poetry run saber config show
poetry run saber config get ai.primary
poetry run saber config set agent.max_iterations 300
poetry run saber config wizard
```

## Keyboard Shortcuts (TUI)

| Shortcut   | Action              |
|------------|---------------------|
| `Ctrl+P`   | Open command palette |
| `Ctrl+L`   | Clear output log     |
| `Ctrl+R`   | Refresh HUD panels   |
| `Ctrl+S`   | Save session to disk |
| `Ctrl+Q`   | Quit                 |

## Output and Reports

Session artefacts are stored under `~/.saber/workspace/<session_id>/`:

```
<session_id>/
├── output/          Raw tool output files
├── scripts/         Generated scripts and payloads
├── loot/            Extracted data and credentials
├── screenshots/     Captured screenshots
├── reports/         Generated reports (Markdown, HTML, PDF)
└── checklist/       Checklist state
```

Generate a report at any time:

```bash
# Inside the TUI / REPL:
generate report

# Or programmatically via the engine:
poetry run python -c "from saber.report.generator import ReportGenerator; ..."
```
