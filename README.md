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
> start the Docker Compose stack. `saber run` follows the same auto-compose check.
> Pass `--skip-compose` only when you manage containers manually.

### Autonomous Run (Docker Sandbox)

`saber run <target>` uses the Docker sandbox executor and autonomous workflow:

```bash
saber run example.com --mode stealth
saber run example.com --parallel-agents 3 --output report.json
```

### Native Interactive Mode (Optional for `saber start`)

Interactive mode can run directly on Kali Linux without the Docker sandbox.
Use `--skip-compose` with `saber start` if your host already has the required tools.
(`saber run` still uses Docker.)

```bash
# Launch SABER start-mode in native mode
saber start --target example.com --mode PENTEST --skip-compose
```

**Native tool installation** — install the tools you need before running:

```bash
# Core recon tools (most are preinstalled on Kali)
sudo apt install -y nmap masscan nikto whatweb sslscan

# Go-based tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/hahwul/dalfox/v2@latest

# ppmap — Prototype Pollution scanner (v4.4.2 Enterprise)
git clone https://github.com/aarsaputra/ppmap-proto-pollution.git /opt/ppmap
cd /opt/ppmap && pip install -r requirements.txt
sudo ln -sf /opt/ppmap/ppmap.py /usr/local/bin/ppmap

# Python-based exploit tools
pipx install sqlmap
pipx install commix
```

SABER auto-detects which tools are available via `shutil.which()`. Missing tools are
gracefully skipped — the AI will suggest alternatives from its metadata database.

## Safety Guardrails

SABER enforces a 3-layer safety system that is **active in both Docker and native mode**:

| Layer | Component | Protection |
|:--|:--|:--|
| 1 | **SupervisionLayer** | Command whitelist (`SAFE_COMMAND_PREFIXES`), dangerous pattern blocklist (`rm -rf /`, `mkfs`, `dd`, `shutdown`), Reflector/Watchdog/Mentor AI guidance system |
| 2 | **SandboxVerifier** | Static analysis of all commands before execution — banned tools (`rm`, `dd`, `chmod`), banned patterns (`curl\|sh`, `nc -e`), excessive piping detection. Optional dry-run in ephemeral container |
| 3 | **Workspace Sandbox** | Path traversal protection on all file I/O — prevents writes outside session workspace |

## ppmap — Prototype Pollution Scanner

SABER includes native integration for [`ppmap v4.4.2 Enterprise`](https://github.com/aarsaputra/ppmap-proto-pollution)
(32 detection methods, 266+ payloads, 15 CVEs, 9 scanner tiers).

**Multi-Signal Enforcement Engine** — ppmap is triggered automatically and deterministically
when the AI detects JavaScript-heavy tech stacks (jQuery, Lodash, Node.js, Express, React, Vue),
JSON content-types, or bracket-notation parameters. This is **not** LLM-dependent — it uses a
weighted scoring system with a threshold of 40 points.

| Signal | Weight | Example |
|:--|:--|:--|
| jQuery detected | 40 | Instant trigger |
| Lodash detected | 35 | +1 signal = trigger |
| Node.js / Express | 30 | +JSON = trigger |
| JSON content-type | 25 | Combined signal |
| Bracket params `user[id]` | 35 | +API path = trigger |

Scan modes: `--poc` (quick), `--scan --no-crawl` (targeted), `--scan-full` (discovery+attack),
`--discover` (recon only). Presets: `--preset quick\|thorough\|stealth`.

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
saber run     <target> [--mode stealth|aggressive] [--max-concurrency N] [--parallel-agents N] [--max-tasks N] [--output FILE] [--skip-compose]
saber tools   list | search <query> | show <tool> | install <tool> [--dry-run] | run <tool> [--args ...] [--dry-run] | update <tool> [--dry-run]
saber session  list | resume <ID> | delete <ID>
saber mode     list | set <MODE>
saber phase    list | jump <PHASE>
saber agent    spawn | list | kill <ID|all>
saber checklist generate | show
saber workspace open | list | export
saber config   show | get <KEY> | set <KEY> <VALUE> | wizard [--quick]
```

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
tools (including `ppmap v4.4.2 Enterprise` with Multi-Signal Enforcement Engine),
a non-root `pentester` user, and a self-signed CA for proxy interception.

## Configuration

All runtime configuration is stored in `~/.saber/config.json`.
Run `saber config wizard` for a guided, step-by-step setup, or use
`saber config get / set` for individual values.

Key sections: `ai` (provider, fallback chain, API keys), `docker` (image, auto-build,
compose), `agent` (iteration limits, reflection, deep-think/research cadence,
dedup), `knowledge`, `prompts`, `browser`, `workspace`, and `report`.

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
