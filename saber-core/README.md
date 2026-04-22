# saber-core

Core engine library for the SABER autonomous AI penetration testing platform.

## Package Layout

| Directory / File | Purpose |
|------------------|---------|
| `ai/` | Multi-provider LLM system — Anthropic, OpenAI, Ollama, Groq, Gemini, xAI (incl. multi-agent Responses API) |
| `agent/` | Agent controller, execution loop, task planner, decision engine |
| `agent/pipeline.py` | Phase-aware pipeline orchestration with confidence-based transitions, tool budgets, and exploration hints |
| `agent/meta_reasoning.py` | Periodic self-reflection and self-consistency voting across reasoning paths |
| `agent/adaptive_learning.py` | Tool performance tracking (recency-decayed), strategy patterns, and per-target memory store |
| `agent/tool_intelligence.py` | Normalised command deduplication, recon-repeat blocking, and per-phase tool budget tracking |
| `agent/supervision.py` | Multi-layered quality guard — Reflector, Watchdog, Mentor, and evidence/reproducibility/impact scoring |
| `agent/context_manager.py` | Five-step progressive context compression with finding protection and phase compaction |
| `agent/waf_detector.py` | WAF fingerprinting from HTTP responses; bypass strategy ranking with historical success rates |
| `agent/user_input.py` | Asynchronous callback protocol for CAPTCHA, TOTP, password, and OTP prompts |
| `skills/` | YAML-based skill playbook architecture |
| `skills/community/airecon_skills/` | Markdown playbooks ported from [airecon-skills](https://github.com/pikpikcu/airecon-skills) |
| `phases/` | Structured pentest phases: RECON → ANALYSE → EXPLOIT → POST-EXPLOIT → REPORT |
| `modes/` | Ten operation modes (PENTEST, RED_TEAM, BUG_BOUNTY, CTF, …) |
| `tools/` | Docker sandbox executor with health monitoring, Playwright browser, Caido proxy client, SearXNG search |
| `memory/` | Three-tier memory: short-term context, SQLite long-term store, ChromaDB vector embeddings |
| `fp_check/` | False-positive detection engine (pattern matching + AI + vendored signatures) |
| `checklist/` | Pre-engagement checklist generation |
| `report/` | Report generation in Markdown, HTML, and PDF |
| `knowledge/` | Lazy-loading of vendored AIRecon JSON (correlations, OWASP, WAF, skills metadata) |
| `prompts/` | `PromptCatalog` — vendored AIRecon prompts plus the SABER-specific `system_saber.txt` |
| `vendor/airecon_promax/` | Bundled data and prompts from [airecon-promax](https://github.com/yuusha-project/airecon-promax) |

## Docker Health Monitoring

`DockerExecutor` (`tools/docker.py`) provides:

- **Container-gone detection** — recognises OOM kills, broken pipes, daemon errors, and removal events.
- **Post-mortem analysis** — maps exit codes to human-readable causes (137 → OOM, 139 → segfault, 143 → SIGTERM).
- **Auto-recovery** — exponential back-off up to 30 seconds; removes the crashed container and re-creates it.
- **Startup health gate** — requires three consecutive passing health checks before the container is considered ready.
- **Auto-build** — if the configured image is not present locally and `docker.auto_build` is enabled, the executor will build the image from `docker/containers/` before starting the container.

## Vendored Knowledge and Prompts

JSON files under `saber/vendor/airecon_promax/data/` and prompt templates under
`saber/vendor/airecon_promax/prompts/` are included in the wheel via `pyproject.toml`
so that `importlib.resources` resolves them at run time.

- **Overriding prompts:** place files in `~/.saber/prompts/` using the same relative
  paths as upstream (e.g. `penetration_test.txt`, `phases/recon.txt`, or
  `system_saber.txt` for the SABER system message).
- **Configuration:** `knowledge.enabled` and `knowledge.max_context_chars` control
  curated knowledge injection. `prompts.use_airecon_knowledge`,
  `prompts.inject_phase_prompts`, and `prompts.profile` tune planner and decision
  prompt construction.

## Agent Configuration

The `AgentConfig` section of `~/.saber/config.json` exposes:

| Field                 | Default | Description |
|-----------------------|---------|-------------|
| `max_iterations`      | 500     | Maximum iterations per session run |
| `checkpoint_interval` | 5       | Iterations between automatic checkpoints |
| `self_eval_interval`  | 10      | Iterations between progress evaluations |
| `compress_interval`   | 15      | Iterations between context compression passes |
| `reflection_interval` | 15      | Iterations between meta-reasoning reflections |
| `consistency_calls`   | 2       | Alternative reasoning paths for self-consistency checks |
| `repeat_tool_limit`   | 2       | Maximum duplicate tool executions before blocking |
| `deep_think_enabled`  | true    | Enable phase-aware deep-thinking in RECON/ANALYZE |
| `deep_think_interval` | 3       | Iteration cadence for deep-thinking checkpoints |
| `research_enabled`    | true    | Enable SearXNG-backed research enrichment |
| `research_interval`   | 4       | Iteration cadence for research checkpoints |
| `research_top_k`      | 5       | Max research results ingested per checkpoint |
| `fp_threshold`        | 0.7     | Confidence threshold for false-positive filtering |
| `dedup_similarity`    | 0.75    | Cosine similarity threshold for finding deduplication |

## Installation

```bash
cd saber-core
poetry install
```

## Running Tests

```bash
cd saber-core
python -m pytest tests/ -q
```
