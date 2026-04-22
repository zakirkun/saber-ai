# saber-core

`saber-core` is the engine package that powers SABER planning, execution,
memory, safety controls, and reporting.

## What this package includes

- AI provider routing and prompt orchestration.
- Phase-aware autonomous and interactive agent logic.
- Tool execution backends (Docker sandbox and local execution support).
- Skill loading and execution pipelines.
- Session memory, findings processing, and report generation.

## Module map

| Module | Responsibility |
|--------|----------------|
| `saber/ai/` | Multi-provider AI clients and routing (Anthropic, OpenAI, Gemini, Groq, Ollama, xAI) |
| `saber/agent/` | Core control loop, planning, workflows, cognition hooks, and supervision |
| `saber/tools/` | Tool registry, sandbox executors, integrations, and command guardrails |
| `saber/skills/` | Skill definitions, registries, and execution pipeline |
| `saber/memory/` | Short-term context, long-term store, and vector memory integration |
| `saber/report/` | Report rendering and export paths |
| `saber/knowledge/` | Knowledge loading and context injection |
| `saber/prompts/` | Prompt catalog and profile-aware prompt composition |
| `saber/vendor/airecon_promax/` | Vendored upstream prompts and data assets |

## Development install

From repository root:

```bash
cd saber-core
poetry install
```

If you run commands from `saber-cli`, this package is installed as a local path
dependency (`../saber-core`).

## Core engine behavior highlights

- **Phase pipeline:** supports structured testing flow from recon through reporting.
- **Cognition controls:** configurable deep-think and research cadence in
  RECON/ANALYZE (`deep_think_*`, `research_*`).
- **Safety defaults:** conservative execution defaults for destructive/autonomous
  exploit behavior.
- **Docker resilience:** health checks, post-mortem handling, and recovery logic in
  `saber/tools/docker.py`.

## Agent configuration reference

`AgentConfig` values live in `~/.saber/config.json` under `agent`.

| Field | Default | Description |
|------|---------|-------------|
| `max_iterations` | `500` | Max loop iterations per session/run |
| `checkpoint_interval` | `5` | Iteration interval for automatic checkpoints |
| `self_eval_interval` | `10` | Iteration interval for progress self-evaluation |
| `compress_interval` | `15` | Iteration interval for context compression |
| `reflection_interval` | `15` | Iteration interval for reflective reasoning |
| `consistency_calls` | `2` | Alternative reasoning calls for consistency checks |
| `repeat_tool_limit` | `2` | Max repeated tool usage before blocking |
| `deep_think_enabled` | `true` | Enable deep-thinking checkpoints in RECON/ANALYZE |
| `deep_think_interval` | `3` | Iteration cadence for deep-thinking checkpoints |
| `research_enabled` | `true` | Enable research enrichment in RECON/ANALYZE |
| `research_interval` | `4` | Iteration cadence for research checkpoints |
| `research_top_k` | `5` | Max research rows ingested per checkpoint |
| `fp_threshold` | `0.7` | Confidence threshold for false-positive filtering |
| `dedup_similarity` | `0.75` | Similarity threshold for finding deduplication |

## Quality checks

Run checks from `saber-core/`:

```bash
poetry run ruff check saber tests
poetry run mypy saber
poetry run pytest -q
```

Run a single test file:

```bash
poetry run pytest tests/test_xai_multi_agent.py -q
```

## Vendored assets and prompt overrides

Vendored data and prompt templates are shipped with the package for runtime
loading via `importlib.resources`.

- Data: `saber/vendor/airecon_promax/data/`
- Prompts: `saber/vendor/airecon_promax/prompts/`

User overrides are loaded from:

- `~/.saber/prompts/`
- `~/.saber/skills/`

## Related documentation

- `../README.md`
- `../docs/installation.md`
- `../docs/usage.md`
- `../docs/core-internals.md`
- `../docs/architecture.md`
