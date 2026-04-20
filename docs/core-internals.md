# Core Internals

A deep dive into the `saber-core` engine: the agent loop, intelligence modules,
AI provider system, memory, skills, and tooling.

## Agent Loop (`agent/loop.py`)

The `AgentLoop` is the heartbeat of every SABER session. A single run proceeds
through the following stages:

### 1. Initialisation

```
ensure_container()          Start or connect to the Kali Docker sandbox
sandbox.initialize()        Prepare workspace directories inside the container
memory.initialize(id)       Open SQLite + ChromaDB connections
inject target memory        Load prior intelligence from TargetMemoryStore
```

### 2. Planning

```
planner.think(objective)    Extended thinking / deep reasoning
planner.create_plan(obj)    Produce an ExecutionPlan (list of PlanSteps)
```

Each `PlanStep` contains: `phase`, `skill`, `tool`, `args`, `description`,
`expected_output`, and `success_criteria`.

### 3. Execution (per iteration)

```
build context               Pipeline prompt + meta-reflection + adaptive hints
decision = decide(context)  DecisionEngine selects tool/skill/action
execute tool                DockerExecutor.exec(command) or SkillExecutor.run(skill)
FP check                    FalsePositiveEngine filters results
extract findings            AI-assisted JSON extraction from tool output
update session              Append findings, bump iteration counter
```

### 4. Periodic Hooks

| Hook | Interval | Purpose |
|------|----------|---------|
| Checkpoint | `checkpoint_interval` (default 5) | `planner.evaluate_progress` → may advance phase |
| Self-evaluation | `self_eval_interval` (default 10) | Progress percentage logging |
| Context compression | `compress_interval` (default 15) | `ContextManager.compress()` — 5-step progressive |
| Meta-reasoning | `reflection_interval` (default 15) | `MetaReasoningEngine.reflect()` — self-consistency |

### 5. Phase Advancement

Two mechanisms work in parallel:

- **PipelineEngine** — automatic transitions based on confidence metrics, tool
  budgets, and timeouts (RECON → ANALYSE → EXPLOIT → REPORT → COMPLETE).
- **Checkpoint planner** — the `evaluate_progress` AI call returns
  `should_advance_phase`; when true, the loop calls `_advance_phase()`.

### 6. Teardown

```
save learning state         AdaptiveLearningEngine persists to ~/.saber/learning/
save target memory          TargetMemoryStore persists to ~/.saber/memory/by_target/
memory.close()              Close SQLite and ChromaDB connections
merge findings              Deduplicate and merge into session
```

---

## Intelligence Modules

### PipelineEngine (`agent/pipeline.py`)

Phase-aware orchestration with per-phase `PhaseConfig`:

- **Tool budgets** — maximum number of tool invocations per phase.
- **Exploration hints** — injected into the AI context to guide tool selection.
- **Confidence thresholds** — a phase transitions only when its confidence exceeds
  the configured minimum.
- **Soft and hard timeouts** — soft timeout triggers a transition recommendation;
  hard timeout forces it.
- **CTF fast-track** — in CTF mode, transitions are accelerated.

### MetaReasoningEngine (`agent/meta_reasoning.py`)

- **Self-reflection** — every `reflection_interval` iterations, the engine asks the
  AI to evaluate its own progress, identify blind spots, and suggest course
  corrections. The output is injected into subsequent planning context.
- **Self-consistency** — for critical decisions, the engine generates `N` alternative
  reasoning paths and takes a majority vote to reduce hallucination risk.

### AdaptiveLearningEngine (`agent/adaptive_learning.py`)

- Tracks tool performance (success rate, execution time) with recency decay.
- Learns strategy patterns (e.g. "nuclei then manual verification" works well).
- Maintains per-tool recommendation scores.
- State is persisted in `~/.saber/learning/`.

### TargetMemoryStore (`agent/adaptive_learning.py`)

- Per-target intelligence: discovered endpoints, vulnerabilities, WAF bypasses,
  technology stack.
- Persisted in `~/.saber/memory/by_target/<target_hash>/`.
- Automatically loaded when the same target is engaged again.

### CommandDedup (`agent/tool_intelligence.py`)

- Normalises commands (strips timestamps, output flags) before comparing.
- Blocks exact-duplicate executions and repeated reconnaissance scans.

### ToolBudgetTracker (`agent/tool_intelligence.py`)

- Enforces per-phase budgets configured in `PipelineEngine.PhaseConfig`.
- Logs warnings when budgets are exhausted.

### SupervisionLayer (`agent/supervision.py`)

Four guards run after every tool execution:

| Guard     | Behaviour |
|-----------|-----------|
| Reflector | Escalating prompts when the AI produces text-only responses without actionable output |
| Watchdog  | Auto-extracts executable commands from verbose AI responses |
| Mentor    | Injects post-execution guidance based on tool output patterns |
| Quality   | Scores each finding on evidence, reproducibility, and impact (0–1 each) |

### PpmapEnforcementGate (`agent/ppmap_engine.py`)

Deterministic, signal-based execution trigger for the ppmap Prototype Pollution
scanner. Runs after every tool result is processed — **not LLM-dependent**.

- Collects signals from tech stack (jQuery/Lodash/Node.js), content-type, URL
  structure (bracket params, `/api/` paths), and JS file presence.
- Weighted scoring with threshold of 40 — e.g. jQuery alone (40) triggers immediately.
- Anti-noise filters skip static files and non-JS backends.
- `PpmapExecutionVerifier` tracks the lifecycle (CREATED → EXECUTED → FINDING_STORED)
  to ensure no enforced tasks are silently dropped.

### ContextManager (`agent/context_manager.py`)

Five-step progressive compression:

1. Strip duplicate whitespace and ANSI codes.
2. Truncate long tool outputs to `max_context_chars`.
3. Summarise old conversation turns via the AI provider.
4. Compact completed-phase context into one-line summaries.
5. Protect finding context from being compressed away.

### WAFDetector (`agent/waf_detector.py`)

- Analyses HTTP response headers, body patterns, and status codes.
- Builds a `WAFProfile` with vendor, confidence, and known bypass strategies.
- Ranks bypasses by historical success rate and injects recommendations into
  the AI planning context.

### UserInputProtocol (`agent/user_input.py`)

- Pauses the agent loop when interactive input is required (CAPTCHA, TOTP,
  password, OTP).
- In TUI mode a modal dialog is shown; in plain REPL mode a standard prompt
  is used; in headless mode a configurable timeout applies.

---

## AI Provider System

### Provider Hierarchy

```
AIProvider (abstract base)
├── AnthropicProvider    Claude Sonnet 4 — extended thinking, tools, streaming
├── OpenAIProvider       GPT-4o — tools, streaming
├── GroqProvider         Llama 3 70B — fast inference, tools
├── GeminiProvider       Gemini 2.0 Flash
├── OllamaProvider       Local models — <think> block detection
└── XAIProvider          Grok 3 (Chat Completions) / Grok 4.20 Multi-Agent (Responses API)
```

### AIRouter

- Selects a provider for each task type: `think`, `plan`, `decide`, `generate`,
  `stream`.
- Falls back through the configured chain on provider errors.
- Supports separate `thinking_provider` for extended-reasoning tasks.

---

## Memory System

| Tier | Module | Backend | Description |
|------|--------|---------|-------------|
| Short-term | `memory/short_term.py` | RAM | Rolling context window; older entries are summarised by the AI |
| Long-term | `memory/long_term.py` | SQLite | Findings, credentials, technology stack, timed events |
| Vector | `memory/vector.py` | ChromaDB | Semantic similarity search over findings and summaries |

`MemoryStore` (`agent/memory.py`) exposes a unified interface: `store()`,
`recall()`, `search()`, `close()`.

---

## Skills System

Skills are reusable playbooks that encode domain expertise.

### Formats

| Format | Loader | Source |
|--------|--------|--------|
| YAML | `skills/loader.py` → `SkillDefinition` | `skills/builtin/`, `~/.saber/skills/` |
| Markdown | `skills/md_loader.py` → `SkillDefinition` | `skills/community/airecon_skills/` |

### SkillDefinition Fields

`name`, `version`, `description`, `author`, `tags`, `keywords`, `phase`, `modes`,
`inputs`, `tools`, `steps` (list of `SkillStep`), `thinking_hints`, `playbook_md`,
`fp_rules`, `source_path`.

### SkillRegistry

- Loads all skills from built-in, user, and community directories.
- Provides keyword-based lookup (`find_by_keyword`, `find_by_phase`).
- Optionally merges metadata from `KnowledgeStore` (AIRecon tool correlations).

### SkillExecutor

- Runs skill steps sequentially inside the Docker sandbox.
- Supports conditional execution, per-step timeouts, and variable substitution.

---

## False-Positive Engine

`fp_check/engine.py` runs two passes on every finding:

1. **Pattern matching** — known false-positive patterns from `patterns.py` and
   vendored signature databases.
2. **AI reasoning** — the finding is sent to the LLM with the original tool output
   for contextual verification.

Findings with an FP confidence above `fp_threshold` (default 0.7) are flagged and
excluded from the final report unless manually overridden.
