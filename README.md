<p align="center">
  <img src="./assets/banner.png" />
</p>

# SABER — Autonomous AI Penetration Testing Agent

A production-grade, autonomous, AI-powered penetration testing and security automation platform.

## Repository Structure

```
saber-ai/
├── saber-core/           Core engine library (AI providers, agent loop, skills, tools, memory, phases)
├── saber-cli/            Interactive front-end: Textual TUI and Typer CLI
└── docker/               Docker Compose stack; Kali sandbox in docker/containers/
    └── containers/       Dockerfile, entrypoint, Caido bootstrap, SearXNG template
```

## Preview
<p align="center">
  <img src="./assets/cli.png" />
</p>


## Prerequisites

| Dependency       | Minimum Version | Notes                                              |
|------------------|-----------------|------------------------------------------------------|
| Python           | 3.12+           | 3.14 supported (minor Pydantic v1 deprecation warning) |
| Poetry           | 1.8+            | Manages both `saber-core` and `saber-cli`           |
| Docker Engine    | 24+             | Required for the Kali sandbox and companion services |
| Docker Compose   | v2              | Plugin or standalone                                 |

## Quick Start

```bash
# 1. Install the core engine
cd saber-core && poetry install

# 2. Install the CLI / TUI front-end
cd ../saber-cli && poetry install

# 3. (Optional) Build the Kali sandbox image — `saber start` will run
#    `docker compose up -d` automatically if containers are not running.
cd ../docker && docker compose build kali-sandbox

# 4. Launch SABER (Textual full-screen UI by default)
saber start --target example.com --mode PENTEST

# 5. Or use the plain Rich REPL
saber start --target example.com --plain
```

> **Note:** When invoked from within this repository (or any ancestor directory that
> contains `docker/docker-compose.yml`), `saber start` will automatically detect and
> start the Docker Compose stack. Pass `--skip-compose` to bypass this behaviour.

## Operation Modes

| Mode         | Description                                          |
|--------------|------------------------------------------------------|
| `PENTEST`    | Full black-box penetration test                      |
| `RED_TEAM`   | Adversarial simulation with stealth techniques       |
| `BLUE_TEAM`  | Defensive analysis and threat hunting                |
| `CTF`        | Capture-the-flag challenge solving                   |
| `GRAY`       | Grey-box assessment with partial insider knowledge   |
| `BUG_BOUNTY` | Responsible-disclosure vulnerability hunting         |
| `OSINT`      | Passive open-source intelligence gathering           |
| `API`        | REST / GraphQL / gRPC security testing               |
| `CLOUD`      | AWS / GCP / Azure infrastructure security            |
| `MOBILE`     | Android and iOS application security                 |

## CLI Reference

```text
saber start   [--target TARGET] [--mode MODE] [--plain] [--skip-compose]
saber session  list | resume <ID> | delete <ID>
saber mode     list | set <MODE>
saber phase    list | jump <PHASE>
saber agent    spawn | list | kill <ID|all>
saber checklist generate | show
saber workspace list | open <SESSION_ID> | export (stub/limited)
saber config   show | get <KEY> | set <KEY> <VALUE> | wizard [--quick]
```

### Workspace Command Status

- `saber workspace list` and `saber workspace open <SESSION_ID>` are fully functional.
- `saber workspace export` is currently a stub/limited command and does not yet provide full export support.
- Once full export is implemented, remove this limitation note and restore full `workspace export` command documentation.

For reports today, use the interactive flow via `saber start` and run `generate report` inside the session. You can also use existing report-generation entry points documented in [`docs/usage.md`](docs/usage.md#output-and-reports).

## AI Providers

SABER supports multiple large-language-model providers with configurable automatic
fallback. The active provider and fallback chain are set in `~/.saber/config.json`
(or via `saber config wizard`).

| Provider     | Models (default)                      | Extended Thinking |
|--------------|---------------------------------------|:-----------------:|
| Anthropic    | Claude Sonnet 4                       | Yes               |
| OpenAI       | GPT-4o                                | —                 |
| Google       | Gemini 2.0 Flash                      | —                 |
| Groq         | Llama 3 70B                           | —                 |
| Ollama       | Qwen 3 32B (local, `<think>` detect)  | Yes (local)       |
| xAI          | Grok 3 / Grok 4.20 Multi-Agent       | —                 |

## Docker Infrastructure

The `docker/` directory ships a Compose file that orchestrates four services:

| Service         | Image                          | Purpose                              |
|-----------------|--------------------------------|--------------------------------------|
| `kali-sandbox`  | `saber-kali:latest` (built)    | Offensive tool execution sandbox     |
| `caido`         | `caido/caido:latest`           | Intercepting web proxy               |
| `searxng`       | `searxng/searxng:latest`       | Meta-search engine for OSINT         |
| `chromadb`      | `chromadb/chroma:latest`       | Vector database for long-term memory |

The Kali image (`docker/containers/Dockerfile`) is based on the
[airecon-promax container layout](https://github.com/yuusha-project/airecon-promax/tree/main/airecon/containers)
and ships with 100+ preinstalled reconnaissance, exploitation, and post-exploitation
tools, a non-root `pentester` user, and a self-signed CA for proxy interception.

## Configuration

All runtime configuration is stored in `~/.saber/config.json`.
Run `saber config wizard` for a guided, step-by-step setup, or use
`saber config get / set` for individual values.

Key sections: `ai` (provider, fallback chain, API keys), `docker` (image, auto-build,
compose), `agent` (iteration limits, reflection, dedup), `knowledge`, `prompts`,
`browser`, `workspace`, and `report`.

## Documentation

Comprehensive guides are available in the [`docs/`](docs/) directory:

- [Architecture](docs/architecture.md) — system design and data flow
- [Usage Guide](docs/usage.md) — installation, configuration, running SABER
- [Core Internals](docs/core-internals.md) — agent loop, intelligence modules, AI providers
- [Docker Infrastructure](docs/docker.md) — Compose stack, Kali sandbox, troubleshooting
- [Adding Skills](docs/adding-skills.md) — how to author YAML and Markdown playbooks
- [Roadmap](docs/roadmap.md) — planned milestones and upcoming features

## Licence

This project is released under the [MIT Licence](LICENSE).

## Legal Disclaimer

SABER is developed exclusively for **educational purposes, authorised security
assessments, and ethical hacking**. Users bear sole responsibility for compliance
with all applicable laws and regulations. **Do not use SABER against any system
without explicit, written authorisation from the system owner.**
