# saber-cli

Interactive front-end for the SABER autonomous penetration testing platform.

## Overview

`saber-cli` provides two interfaces for operating SABER:

1. **Textual TUI** (default) — a full-screen terminal application built with
   [Textual](https://github.com/textualize/textual), featuring a real-time agent
   output stream, engagement state dashboard, sandbox workspace file browser,
   context buffer, pre-engagement checklist, and a command palette (`Ctrl+P`).

2. **Plain Rich REPL** (`--plain`) — a traditional line-by-line prompt powered by
   [Rich](https://github.com/Textualize/rich), suitable for headless sessions and
   environments that do not support full-screen rendering.

All administrative subcommands (`session`, `config`, `mode`, `phase`, `agent`,
`checklist`, `workspace`) are implemented with [Typer](https://typer.tiangolo.com/)
and work independently of the TUI.

## Features

- **Textual full-screen UI** — engagement state panel, sandbox workspace tree,
  streaming agent log, context buffer, checklist panel.
- **Command palette** — press `Ctrl+P` to search and invoke commands.
- **Keyboard shortcuts** — `Ctrl+L` clear log, `Ctrl+R` refresh HUD,
  `Ctrl+S` save session, `Ctrl+Q` quit.
- **Docker Compose auto-start** — `saber start` automatically detects and starts
  the Compose stack before launching the TUI. Use `--skip-compose` to bypass.
- **Configuration wizard** — `saber config wizard` walks through provider
  selection, API keys, Docker, workspace, agent, and knowledge settings.
- **Natural-language input** — type objectives in plain English; meta-commands
  (`target`, `mode`, `status`, `spawn`, `kill`, `clear`, `exit`) are handled locally.

## Installation

```bash
cd saber-cli
poetry install
```

> `saber-core` is declared as a path dependency and will be installed automatically.
>
> For dependency/tooling updates (including package-scoped `poetry update` examples), see
> [`docs/usage.md#updating-dependenciestools`](../docs/usage.md#updating-dependenciestools).

## Usage

```bash
# Launch the Textual TUI (default)
poetry run saber start --target example.com

# Launch the Textual TUI with a specific mode
poetry run saber start --target example.com --mode RED_TEAM

# Use the plain Rich REPL instead
poetry run saber start --target example.com --plain

# Resume a previous session
poetry run saber start --resume <SESSION_ID>

# Skip automatic Docker Compose startup
poetry run saber start --target example.com --skip-compose
```

### Administrative Commands

```bash
poetry run saber session  list | resume <ID> | delete <ID>
poetry run saber mode     list | set <MODE>
poetry run saber phase    list | jump <PHASE>
poetry run saber agent    spawn | list | kill <ID|all>
poetry run saber checklist generate | show
poetry run saber workspace open | list | export
poetry run saber config   show | get <KEY> | set <KEY> <VALUE> | wizard [--quick]
```

## TUI Layout

```
┌─────────────────────────────────────────────────────────────────────────┐
│  Header                                                    SABER       │
├──────────────────┬──────────────────────────────────────────────────────┤
│ ▶ ENGAGEMENT     │ ▣ AGENT OUTPUT STREAM                               │
│   STATE          │   (streaming tool results, AI responses, progress)  │
│                  │                                                      │
│ ◇ SANDBOX        ├───────────────────────┬──────────────────────────────┤
│   WORKSPACE      │ ◎ CONTEXT BUFFER      │ ☑ PRE-ENGAGEMENT CHECKLIST  │
│   (file tree)    │                       │                              │
├──────────────────┴───────────────────────┴──────────────────────────────┤
│  Objective or command…                                                  │
├─────────────────────────────────────────────────────────────────────────┤
│  ^Q Quit  ^L Clear  ^S Save  ^R Refresh HUD             ^P Palette    │
└─────────────────────────────────────────────────────────────────────────┘
```

## Theme

The SABER theme (`saber_cli/tui/theme.py`) uses a high-contrast dark palette
optimised for terminal readability:

| Role        | Colour    |
|-------------|-----------|
| Primary     | `#00ff88` |
| Secondary   | `#00d4ff` |
| Accent      | `#ff6b35` |
| Warning     | `#ffd93d` |
| Error       | `#ff3366` |
| Background  | `#07080d` |
| Surface     | `#11131c` |
| Panel       | `#1a1d2e` |
