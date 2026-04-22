# saber-cli

`saber-cli` is the operator-facing package for running SABER from the terminal.
It provides both the full-screen TUI and the command-based REPL/CLI workflow.

## What this package includes

- Textual full-screen interface (`saber start` default path).
- Plain Rich REPL fallback (`saber start --plain`).
- In-session autonomous workflow via `autonomous` meta-command.
- Administrative command groups (sessions, modes, phases, agents, workspace,
  checklist, config, and tool catalog).

## Install (development)

From repository root:

```bash
cd saber-cli
poetry install
```

`saber-core` is installed automatically through the local path dependency.

If `saber` is not available on your shell PATH, run through Poetry:

```bash
poetry run saber --version
```

## Primary commands

```text
saber start   [--target TARGET] [--mode MODE] [--plain] [--resume ID] [--skip-compose]
  interactive meta-command:
  autonomous [target] [--mode stealth|aggressive] [--max-concurrency N] [--parallel-agents N] [--max-tasks N] [--output FILE] [--skip-compose]
saber tools   list|search|show|install|run|update ...
saber session list|resume|delete ...
saber mode    list|set ...
saber phase   list|jump ...
saber agent   spawn|list|kill ...
saber checklist generate|show ...
saber workspace open|list|export ...
saber config  show|get|set|wizard ...
```

## Usage examples

### Interactive startup

```bash
# Textual TUI (default)
saber start --target example.com

# Set mode explicitly
saber start --target example.com --mode RED_TEAM

# Plain REPL
saber start --target example.com --plain

# Resume prior session
saber start --resume <SESSION_ID>
```

### Autonomous startup

```bash
saber start --target target.com --plain
# inside the prompt:
autonomous --mode stealth
autonomous --parallel-agents 3 --output report.json
```

`--mode stealth` starts in stealth behavior and auto-switches to aggressive at
the `EXPLOIT` phase. Use `--mode aggressive` to stay aggressive throughout.

### Tool catalog usage

```bash
saber tools list --source hackingtool
saber tools search subdomain
saber tools show subfinder
saber tools install subfinder --dry-run
saber tools run subfinder --args "-d example.com -silent"
```

## Interactive controls

### Meta-commands inside TUI/REPL

| Command | Effect |
|---------|--------|
| `target https://example.com` | Set current target |
| `mode RED_TEAM` | Switch operation mode |
| `status` | Print session summary |
| `spawn xss on https://...` | Spawn specialist agent |
| `agents` | List active agents |
| `kill <ID>` / `kill all` | Stop agent(s) |
| `clear` | Clear output panel |
| `exit` / `quit` / `q` | Save and exit |

### TUI shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl+P` | Open command palette |
| `Ctrl+L` | Clear output log |
| `Ctrl+R` | Refresh state panels |
| `Ctrl+S` | Save session |
| `Ctrl+Q` | Quit |

## Docker compose behavior

When `docker.compose_auto_up` is enabled, `saber start` can
auto-check and start the compose stack before launching.

Use `--skip-compose` to bypass compose auto-start when the stack is already
managed externally.

## Configuration workflow

Use the interactive wizard for first-time setup and updates:

```bash
saber config wizard
saber config wizard --quick
```

Common direct edits:

```bash
saber config get ai.primary
saber config set ai.primary anthropic
saber config set agent.max_iterations 300
```

## TUI layout reference

```text
+-------------------------------------------------------------------------+
|  Header                                                    SABER         |
+------------------+------------------------------------------------------+
| ENGAGEMENT STATE | AGENT OUTPUT STREAM                                  |
|                  | (tool output, model reasoning summaries, progress)   |
| SANDBOX WORKSPACE+-----------------------+------------------------------+
| (file tree)      | CONTEXT BUFFER        | PRE-ENGAGEMENT CHECKLIST     |
+------------------+-----------------------+------------------------------+
| Objective or command input                                              |
+-------------------------------------------------------------------------+
| ^Q Quit  ^L Clear  ^S Save  ^R Refresh  ^P Palette                      |
+-------------------------------------------------------------------------+
```

## Related documentation

- `../README.md`
- `../docs/installation.md`
- `../docs/usage.md`
- `../docs/features.md`
