# Architecture

This document describes the high-level architecture of the SABER platform, its
package boundaries, data flow, and key design decisions.

## Repository Layout

```
saber-ai/
├── saber-core/               Core engine (pure library, no CLI)
│   └── saber/
│       ├── ai/               LLM provider abstraction and routing
│       ├── agent/            Agent loop, planner, decision engine, intelligence modules
│       ├── memory/           Three-tier memory (RAM, SQLite, ChromaDB)
│       ├── knowledge/        Vendored AIRecon JSON data and lookups
│       ├── skills/           YAML / Markdown playbook architecture
│       ├── tools/            Docker sandbox, browser, Caido proxy, SearXNG
│       ├── modes/            Operation mode profiles (PENTEST, RED_TEAM, …)
│       ├── phases/           Structured pentest phase definitions
│       ├── fp_check/         False-positive detection engine
│       ├── checklist/        Pre-engagement checklist generation
│       ├── report/           Report generation (Markdown, HTML, PDF)
│       ├── prompts/          Prompt catalogue with override support
│       ├── vendor/           Bundled third-party assets
│       ├── config.py         Pydantic configuration schema and loader
│       └── session.py        Session lifecycle management
│
├── saber-cli/                Interactive front-end
│   └── saber_cli/
│       ├── commands/         Typer subcommands (start, config, session, …)
│       ├── runtime/          Bootstrap, compose stack, REPL handlers
│       └── tui/              Textual full-screen UI (panels, theme)
│
└── docker/                   Infrastructure
    ├── docker-compose.yml    Service orchestration
    └── containers/           Kali sandbox Dockerfile, entrypoint, Caido bootstrap
```

## Component Diagram

```
┌────────────────────────────────────────────────────────────────────────────┐
│                              saber-cli                                     │
│                                                                            │
│  ┌─────────────────┐   ┌─────────────────┐   ┌──────────────────────────┐ │
│  │  Typer Commands  │   │  Textual TUI    │   │  Runtime Bootstrap      │ │
│  │  (config, phase, │   │  (app, panels,  │   │  (compose_stack,        │ │
│  │   session, …)    │   │   theme)        │   │   build_saber_runtime)  │ │
│  └────────┬─────────┘   └────────┬────────┘   └───────────┬─────────────┘ │
│           │                      │                         │               │
│           └──────────────────────┼─────────────────────────┘               │
│                                  │                                         │
└──────────────────────────────────┼─────────────────────────────────────────┘
                                   │ on_output callback
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                             saber-core                                     │
│                                                                            │
│  ┌──────────────┐    ┌────────────────────────────────────────────────┐   │
│  │ AgentController│──▶│ AgentLoop                                      │   │
│  │ (spawn, kill) │    │  ┌──────────┐ ┌────────────┐ ┌────────────┐  │   │
│  └──────────────┘    │  │ Planner  │ │ Decision   │ │ Pipeline   │  │   │
│                       │  │          │ │ Engine     │ │ Engine     │  │   │
│  ┌──────────────┐    │  └────┬─────┘ └──────┬─────┘ └──────┬─────┘  │   │
│  │   AIRouter   │◀───│───────┘              │              │         │   │
│  │  ┌─────────┐ │    │  ┌──────────────┐    │    ┌─────────────────┐ │   │
│  │  │Anthropic│ │    │  │ MetaReasoning│    │    │ Supervision     │ │   │
│  │  │ OpenAI  │ │    │  │ AdaptLearn   │    │    │ ContextManager  │ │   │
│  │  │ Ollama  │ │    │  │ WAFDetector  │    │    │ ToolIntelligence│ │   │
│  │  │ Groq    │ │    │  │ UserInput    │    │    └─────────────────┘ │   │
│  │  │ Gemini  │ │    │  └──────────────┘    │                        │   │
│  │  │  xAI    │ │    └──────────────────────┼────────────────────────┘   │
│  │  └─────────┘ │                           │                            │
│  └──────────────┘                           ▼                            │
│                          ┌─────────────────────────────────┐             │
│  ┌──────────────┐        │ Tool Execution Layer             │             │
│  │ MemoryStore  │        │  DockerExecutor ← Kali sandbox   │             │
│  │  short-term  │        │  BrowserAgent  ← Playwright      │             │
│  │  long-term   │        │  CaidoClient   ← HTTP proxy      │             │
│  │  vector      │        │  SearXNGClient ← meta-search     │             │
│  └──────────────┘        │  SkillExecutor ← playbook runner │             │
│                          └─────────────────────────────────┘             │
│  ┌──────────────┐   ┌──────────────┐   ┌──────────────┐                 │
│  │ KnowledgeStore│   │ SkillRegistry│   │ FP Engine    │                 │
│  └──────────────┘   └──────────────┘   └──────────────┘                 │
└────────────────────────────────────────────────────────────────────────────┘
                                   │
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                        Docker Compose Stack                                │
│  kali-sandbox  ·  caido  ·  searxng  ·  chromadb                          │
└────────────────────────────────────────────────────────────────────────────┘
```

## Execution Modes

SABER supports two execution modes, selectable based on the operator's environment:

### Docker Sandbox Mode (Default)

Tools run inside a **Kali Linux Docker container** managed by `DockerExecutor`.
This mode is ideal for non-Kali hosts (Ubuntu, macOS, etc.) where offensive tools
are not natively installed. The Docker image bundles 100+ tools from Kali repositories.

```bash
saber start --target example.com          # Uses Docker sandbox
```

### Host Mode (Native Kali Linux)

For operators already running **Kali Linux** (or any system with pentest tools
installed), SABER can execute tools directly on the host via `LocalExecutor`.
This eliminates the Docker overhead and uses tools already present in the system
PATH.

```bash
saber run target.com                      # Uses host tools directly
saber start --target example.com --plain  # REPL mode, same host execution
```

| Feature | Docker Mode | Host Mode |
|---------|------------|------------|
| Requires Docker | Yes | No |
| Tool installation | Automatic (in image) | Manual (system packages) |
| Execution isolation | Container sandbox | Host process |
| Best for | Non-Kali systems | Kali Linux operators |
| CLI command | `saber start` | `saber run` |
| Tool availability | Fixed (image-bundled) | Dynamic (`shutil.which` check) |

## Data Flow

1. **User input** enters through the Textual TUI or the plain Rich REPL.
2. Meta-commands (`target`, `mode`, `status`, `spawn`, `kill`) are handled locally
   by `repl_handlers.py`; everything else is forwarded to `AgentController`.
3. The controller creates an **AgentLoop**, which:
   - Calls the **TaskPlanner** (AI-driven) to produce an `ExecutionPlan`.
   - Iterates through plan steps, invoking the **DecisionEngine** for tool/action
     selection each iteration.
   - Executes tools inside the **Kali Docker sandbox** via `DockerExecutor`.
   - Runs **FP Engine** after every tool execution to filter false positives.
   - Periodically triggers **MetaReasoning** (self-reflection), **ContextManager**
     (compression), and **Supervision** (quality scoring).
   - Evaluates progress at checkpoint intervals and may re-plan or advance the
     phase automatically.
4. **Findings** are accumulated in the `Session` object, persisted to disk, and
   optionally stored in the vector database for semantic recall.
5. The **report generator** produces a structured Markdown / HTML / PDF report
   from the session findings at the end of a run or on demand.

## AI Provider Routing

`AIRouter` selects a provider for each task type (`think`, `plan`, `decide`,
`generate`, `stream`) by attempting the primary provider first, then walking the
configured fallback chain. Each provider implements the `AIProvider` abstract base
class. Extended-thinking support is available on Anthropic, Ollama (via `<think>`
block detection), and xAI (multi-agent Responses API).

## Phase Progression

SABER employs **two complementary phase-advancement mechanisms**:

1. **PipelineEngine** — confidence-based automatic transitions with per-phase tool
   budgets, soft/hard timeouts, and exploration hints. Phases tracked:
   `RECON → ANALYSE → EXPLOIT → REPORT → COMPLETE`.

2. **Checkpoint evaluation** — the planner periodically evaluates progress and may
   recommend advancing to the next phase. Phases tracked:
   `RECON → ANALYSE → EXPLOIT → POST_EXPLOIT → REPORT`.

Both mechanisms update `session.current_phase` and are complementary rather than
conflicting; the pipeline engine governs automated flow while the checkpoint
evaluation provides AI-reasoned overrides.

## Memory Architecture

| Tier | Backend | Purpose | Lifetime |
|------|---------|---------|----------|
| Short-term | RAM | Rolling context window with LLM summarisation | Per-run |
| Long-term | SQLite (`~/.saber/memory.db`) | Findings, credentials, tech, events | Persistent |
| Vector | ChromaDB (HTTP) | Semantic recall of findings and context summaries | Persistent |

`MemoryStore` (`agent/memory.py`) provides a unified façade over all three tiers.

## Security Model

- **Docker mode:** all tool execution occurs inside the Docker sandbox, never on
  the host. The container uses configurable network and privilege settings.
- **Host mode:** tools run directly on the host via `LocalExecutor`. A
  `CommandGuard` validates every command before execution and blocks unsafe
  operations. This mode is designed for operators who understand the risk of
  running tools on their own system (e.g. Kali Linux pentesters).
- `allow_destructive` defaults to `false`; destructive actions require explicit opt-in.
- The supervision layer scores every agent action for evidence, reproducibility,
  and impact before it reaches the final report.
- User-input protocol (`UserInputProtocol`) pauses the agent loop for interactive
  credentials (CAPTCHA, TOTP, passwords) rather than guessing.

### Guardrail Layers (Active in Both Modes)

| Layer | Component | File |
|:--|:--|:--|
| 1 | `SupervisionLayer` — command whitelist, dangerous pattern blocklist, Reflector/Watchdog/Mentor | `agent/supervision.py` |
| 2 | `SandboxVerifier` — static analysis, banned tools/patterns, optional dry-run | `agent/sandbox_verifier.py` |
| 3 | `Sandbox` — path traversal protection on workspace I/O | `tools/sandbox.py` |

### Tool Enforcement Engines

The `PpmapEnforcementGate` (`agent/ppmap_engine.py`) provides deterministic,
signal-based triggering for the ppmap Prototype Pollution scanner. It uses a
weighted scoring model (tech stack, content-type, URL structure) to ensure ppmap
runs when conditions are met, regardless of LLM reasoning. An `ExecutionVerifier`
tracks the full lifecycle to prevent silent task drops.
