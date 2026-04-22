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

### venv + Poetry Workflow (Recommended)

```bash
# Create one repository-level virtualenv
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1

# Keep Poetry environments inside each package for reproducibility
poetry config virtualenvs.in-project true --local
```

Run Poetry commands from the package directory you are working in:
- `cd saber-core && poetry install`
- `cd saber-cli && poetry install`

## First-Run Configuration

Run the interactive wizard to set your AI provider, API keys, and Docker
preferences:

```bash
saber config wizard
```

For a minimal setup (provider + API key only):

```bash
saber config wizard --quick
```

The wizard writes `~/.saber/config.json`. You can also edit values directly:

```bash
saber config set ai.primary anthropic
saber config set ai.providers.anthropic.api_key sk-ant-…
saber config show
```

### Configuration Sections

| Section     | Key Fields                                                         |
|-------------|--------------------------------------------------------------------|
| `ai`        | `primary`, `thinking_provider`, `fallback_chain`, `providers.*`    |
| `docker`    | `kali_image`, `auto_build`, `compose_auto_up`, `command_timeout`   |
| `agent`     | `max_iterations`, `reflection_interval`, `repeat_tool_limit`, `deep_think_*`, `research_*` |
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
saber start --skip-compose
```

## Autonomous Run Mode (`saber run`)

`saber run <target>` now executes in the Docker sandbox by default and aligns
with the same Compose auto-start flow as `saber start`.

```bash
# Autonomous pentest (Docker sandbox)
saber run target.com

# With options
saber run target.com --mode aggressive --max-concurrency 10
saber run target.com --parallel-agents 3
saber run target.com --output report.json

# Skip compose auto-up if you already manage containers manually
saber run target.com --skip-compose
```

When `docker.compose_auto_up` is enabled, `run` checks Docker and starts the
stack if required (`docker compose up -d`).

Autonomous `run` mode now follows a fixed pipeline:

`RECON -> ENUM -> ANALYZE -> EXPLOIT -> REPORT`

In `RECON` and `ANALYZE`, cognition hooks can run periodic deep-thinking and
SearXNG-backed research passes. Control them with:

- `agent.deep_think_enabled` / `agent.deep_think_interval`
- `agent.research_enabled` / `agent.research_interval` / `agent.research_top_k`

Virtual integrations are available in autonomous mode:
- `caido_*` tools (proxy history/findings via GraphQL)
- `searxng_*` tools (OSINT and exploit reference searches)

## Starting SABER

### Textual TUI (Default)

```bash
saber start --target example.com
saber start --target example.com --mode RED_TEAM
saber start --resume <SESSION_ID>
```

The TUI opens a full-screen interface with:
- **Engagement state** — session, scope, phase, iteration, recent findings.
- **Sandbox workspace** — live file tree of the session working directory.
- **Agent output stream** — real-time tool results and AI responses.
- **Context buffer** and **checklist** side panels.
- **Command palette** — press `Ctrl+P` for system commands.

### Plain REPL

```bash
saber start --target example.com --plain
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
saber session list
saber session resume <ID>
saber session delete <ID>

# Modes and phases
saber mode list
saber mode set BUG_BOUNTY
saber phase list
saber phase jump EXPLOIT

# Workspace
saber workspace list
saber workspace open <SESSION_ID>

# Checklist
saber checklist generate --target example.com

# Tools catalog (hackingtool + SABER metadata)
saber tools list --source hackingtool
saber tools search subdomain
saber tools show subfinder
saber tools install subfinder
saber tools run subfinder --args "-d example.com -silent"

# Preview commands without executing
saber tools install subfinder --dry-run
saber tools run subfinder --args "-d example.com -silent" --dry-run

# Configuration
saber config show
saber config get ai.primary
saber config set agent.max_iterations 300
saber config wizard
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
python -c "from saber.report.generator import ReportGenerator; ..."
```
