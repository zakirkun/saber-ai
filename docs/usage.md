# Usage Guide

This guide explains how to operate SABER day to day after installation.

If you have not installed the project yet, start with `docs/installation.md`.

## Quick start workflows

### Interactive workflow (operator-in-the-loop)

```bash
saber start --target example.com --mode PENTEST
```

Use this when you want to steer decisions in real time through the TUI/REPL.

### Autonomous workflow (task-driven)

```bash
saber start --target example.com --plain
# inside the prompt:
autonomous --mode stealth --output report.json
```

Use this for automated execution with structured phase progression.

## `saber start` (interactive)

`saber start` launches the primary operator interface.

### Common options

| Option | Description |
|--------|-------------|
| `--target`, `-t` | Target URL/domain for the current session |
| `--mode`, `-m` | Operation mode (for example `PENTEST`, `RED_TEAM`, `BUG_BOUNTY`) |
| `--plain` | Use the line-by-line Rich REPL instead of Textual full-screen UI |
| `--resume <ID>` | Resume an existing session |
| `--skip-compose` | Skip automatic compose startup checks |

### Examples

```bash
# Textual TUI (default)
saber start --target example.com

# Specific mode
saber start --target example.com --mode RED_TEAM

# Plain REPL
saber start --target example.com --plain

# Resume prior session
saber start --resume <SESSION_ID>
```

### TUI keyboard shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl+P` | Open command palette |
| `Ctrl+L` | Clear output stream |
| `Ctrl+R` | Refresh state panels |
| `Ctrl+S` | Save session |
| `Ctrl+Q` | Quit |

### Interactive meta-commands

Inside TUI/REPL, these commands are handled locally:

| Command | Effect |
|---------|--------|
| `target https://example.com` | Set current engagement target |
| `mode RED_TEAM` | Switch operation mode |
| `autonomous [target] ...` | Launch autonomous run and merge results into current session |
| `status` | Print session summary |
| `spawn xss on https://...` | Spawn a specialist agent |
| `agents` | List active agents |
| `kill <ID>` / `kill all` | Stop agent(s) |
| `clear` | Clear output log |
| `exit` / `quit` / `q` | Save and exit |

Any non-meta input is treated as a natural-language objective.

## `autonomous` (in-session autonomous workflow)

Inside `saber start` (TUI or plain REPL), use the local `autonomous` meta-command
to launch autonomous workflow against the current or provided target.

### Common options

| Option | Description |
|--------|-------------|
| `--mode`, `-m` | `stealth` (auto-switches to aggressive at `EXPLOIT`) or `aggressive` |
| `--max-concurrency`, `-c` | Max worker concurrency |
| `--parallel-agents`, `-p` | Number of parallel autonomous agents |
| `--max-tasks` | Global task cap |
| `--output`, `-o` | Write JSON report to path |
| `--skip-compose` | Skip automatic compose startup checks |

### Examples

```bash
autonomous
autonomous target.com --mode aggressive --max-concurrency 10
autonomous target.com --parallel-agents 3 --output report.json
```

`stealth` begins conservatively, then auto-escalates to aggressive behavior at
the `EXPLOIT` phase.

### Autonomous phase pipeline

`RECON -> ENUM -> ANALYZE -> EXPLOIT -> REPORT`

### Cognition and research controls

RECON/ANALYZE can run periodic cognition and research enrichment:

- `agent.deep_think_enabled`
- `agent.deep_think_interval`
- `agent.research_enabled`
- `agent.research_interval`
- `agent.research_top_k`

## Compose auto-start behavior

When `docker.compose_auto_up` is enabled, `saber start` can check and start the
Docker stack before autonomous execution.

Use `--skip-compose` when you intentionally manage stack lifecycle yourself.

## Configuration workflow

### Guided setup

```bash
saber config wizard
```

Minimal setup:

```bash
saber config wizard --quick
```

### Direct key editing

```bash
saber config get ai.primary
saber config set ai.primary anthropic
saber config set agent.max_iterations 300
saber config show
```

### Main configuration domains

| Domain | Typical keys |
|--------|--------------|
| `ai` | `primary`, `thinking_provider`, `fallback_chain`, `providers.*` |
| `docker` | `kali_image`, `auto_build`, `compose_auto_up`, `command_timeout` |
| `agent` | `max_iterations`, `reflection_interval`, `deep_think_*`, `research_*` |
| `knowledge` | `enabled`, `max_context_chars` |
| `prompts` | `profile`, `use_airecon_knowledge`, `inject_phase_prompts` |
| `workspace` | `base_dir`, `auto_screenshot`, `save_raw_output` |

Config file path: `~/.saber/config.json`

## Tool catalog commands

Use `saber tools` to inspect and operate tool metadata:

```bash
saber tools list --source hackingtool
saber tools search subdomain
saber tools show subfinder
saber tools install subfinder
saber tools run subfinder --args "-d example.com -silent"
saber tools update subfinder
```

Dry-run examples:

```bash
saber tools install subfinder --dry-run
saber tools run subfinder --args "-d example.com -silent" --dry-run
```

## Administrative commands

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

# Agent lifecycle
saber agent list
saber agent kill all

# Workspace and checklist
saber workspace list
saber workspace open <SESSION_ID>
saber checklist generate --target example.com
```

## Outputs and reports

Session artifacts are stored in `~/.saber/workspace/<session_id>/`:

```text
<session_id>/
|- output/       Raw tool outputs
|- scripts/      Generated scripts/payloads
|- loot/         Extracted artifacts
|- screenshots/  Captured screenshots
|- reports/      Rendered reports
`- checklist/    Checklist state
```

Generate report during interactive sessions using the objective prompt:

```text
generate report
```

For autonomous runs, provide `--output` to persist a JSON report file.

## Typical end-to-end flow

```bash
# 1) Configure
saber config wizard

# 2) Start interactive mode
saber start --target target.com --plain

# 3) In prompt, run autonomous assessment
autonomous --mode stealth --output run-report.json

# 4) Inspect sessions and artifacts
saber session list
saber workspace open <SESSION_ID>

# 5) Continue interactively if needed
saber start --resume <SESSION_ID>
```

## Related docs

- `docs/installation.md`
- `docs/features.md`
- `docs/docker.md`
- `docs/architecture.md`
