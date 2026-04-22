# Feature Overview

SABER combines an autonomous security-testing engine with an operator-facing
terminal experience. This page summarizes the platform capabilities by domain.

## Core capabilities

| Area | Capability | Description |
|------|------------|-------------|
| Execution modes | Interactive and autonomous | `saber start` for guided sessions, `saber run` for autonomous workflows |
| Workflow model | Phase-aware progression | Structured lifecycle: `RECON -> ENUM -> ANALYZE -> EXPLOIT -> REPORT` |
| AI orchestration | Multi-provider routing | Supports Anthropic, OpenAI, Gemini, Groq, Ollama, and xAI with fallback chains |
| Runtime | Docker-first sandboxing | Kali container for tool execution, plus companion services via Compose |
| Operator UX | TUI + REPL | Textual full-screen interface and plain Rich REPL fallback |
| Data and reporting | Persistent artifacts | Session workspaces, findings, outputs, and generated reports |

## Agent and reasoning features

- Phase-aware planning and decision loops with iteration budgets and transitions.
- Cognitive hooks for RECON and ANALYZE, including configurable deep-thinking cadence.
- Research enrichment via SearXNG during reconnaissance/analysis checkpoints.
- Specialist-agent spawning for parallel objective decomposition.
- Tool deduplication, repeat limits, and adaptive strategy memory.

## Security and safety features

- Command guardrails for blocked binaries and protected path access.
- Workspace-bound file operations to reduce accidental host impact.
- Safe execution defaults (`allow_destructive = false`, `allow_auto_exploit = false`).
- Execution environment controls (`container` or `host` for interactive mode).
- Operator-visible status and rationale traces in CLI/TUI output streams.

## Tooling and integrations

- Docker executor with sandbox lifecycle and health handling.
- Tool catalog commands:
  - `saber tools list`
  - `saber tools search <query>`
  - `saber tools show <tool>`
  - `saber tools install <tool>`
  - `saber tools run <tool> --args "..."`
  - `saber tools update <tool>`
- Virtual integrations:
  - `caido_*` for proxy/history/finding workflows.
  - `searxng_*` for OSINT and research augmentation.

## Session and artifact management

- Session lifecycle commands (`list`, `resume`, `delete`).
- Workspace directories per session under `~/.saber/workspace/<session_id>/`.
- Structured artifact folders (`output`, `scripts`, `loot`, `screenshots`, `reports`).
- Report generation in markdown/html/pdf pathways.

## Configuration and extensibility

- Central config in `~/.saber/config.json`.
- Interactive setup via `saber config wizard`.
- Key tuning domains:
  - `ai` provider routing and fallback.
  - `agent` behavior, iteration limits, and cognition cadence.
  - `docker` compose auto-up and image settings.
  - `knowledge` and `prompts` injection controls.
- Extensible skills system with built-in and community playbooks.

## Related docs

- `docs/installation.md` - setup and environment preparation.
- `docs/usage.md` - command workflows and operator guidance.
- `docs/architecture.md` - internals and system design.
- `docs/core-internals.md` - implementation-level module behaviors.
