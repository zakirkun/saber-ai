# SABER — Technical Audit (Automated Penetration Testing Engine)

Date: 2026-04-12

This document is a deep technical audit of the SABER core agent and orchestration code present in this repository. It is written from source code inspection and maps code paths, decision logic, safety controls, and recommendations suitable for a developer/security team to act on.

---

## 1. Overview Sistem

- **Tujuan utama:** Otomasi end-to-end penetration testing (discovery → analysis → exploitation → report) dengan agen otonom yang menggabungkan LLM-driven planning dan eksekusi CLI tools yang dijalankan di host atau sandbox container.
- **Masalah yang diselesaikan:** Mengurangi pekerjaan manual pentest; mengatur anggaran/duplikasi/penjadwalan; deteksi WAF; rekomendasi bypass; AI-driven payload generation; session persistence dan scope enforcement.
- **Target pengguna:** pentesters / red-teamers / security researchers / integrator/operator.

## 2. Arsitektur & Struktur Project

- Lokasi inti: `saber-core/saber/agent/` (loop, controller, planner, pipeline, throttler, tool_intelligence, waf_detector, payload_gen).
- Komponen utama:
  - `AgentController` — membuat primary/specialist agents, memilih executor, registrasi tools.
  - `AgentLoop` — komposisi lifecycle/tool_exec/iteration/supervision (public: `run(objective)`).
  - `TaskPlanner` — prompt injection + AI plan generation → `ExecutionPlan`/`PlanStep`.
  - `PipelineEngine` — phase management, recommended/blocked tools, budgets, transition logic.
  - `DynamicWorkflowEngine` — async priority queue + workers + scoring + throttling.
  - `CommandDedup`, `ToolBudgetTracker` — normalisasi/hashing, repeat blocking, per-phase budgets.
  - `WAFDetector` — header/body signature detection + bypass ranking.
  - `AIPayloadGenerator` — LLM payload generation + validation heuristics.
  - Executors: `BaseExecutor`, `LocalExecutor`, `DockerExecutor` — execution isolation and health management.
  - `CommandGuard` — security filtering for commands (blocked commands, protected paths, redirection checks).
  - `ToolRegistry` + vendored `tools_meta.json` — tool templates & alternatives.
  - `KnowledgeStore` — vendored airecon-promax JSON assets for signatures, skills, tool metadata.
  - `SessionManager` — persistence, workspace layout, scope enforcement.

Hub data flow: user → `Session` → `AgentController` → `AgentLoop` → `TaskPlanner` (AI) → tasks queued → worker → `Throttler`/`Guard`/`Dedup` → `Executor.exec` → stdout → `WAFDetector`/`FalsePositiveEngine`/`PipelineEngine`/`SharedContext` → findings saved.

## 3. Workflow / Alur Kerja (Step-by-step)

1. Session creation: `SessionManager.create()` creates session workspace.
2. Start agent: `AgentController.start_primary(objective)` → `_create_agent()` → `AgentLoop`.
3. Plan generation: `TaskPlanner.create_plan()` calls `AIRouter.plan` (LLM) → `ExecutionPlan` (list of `PlanStep`).
4. Task enqueue: `PentestTask` objects placed into `asyncio.PriorityQueue` (priority + `ScoringEngine` score).
5. Worker execution:
   - `AdaptiveThrottler.acquire(host)` ensures per-host concurrency and delay.
   - `CommandDedup` checks duplicates; `CommandGuard.validate()` validates command safety.
   - `executor.exec(command)` invoked (`LocalExecutor` or `DockerExecutor`).
6. Post-exec processing:
   - `WAFDetector.detect_from_response()` uses header/body signatures.
   - `FalsePositiveEngine.analyze()` checks vendor regexes, patterns, then AI as needed.
   - `PipelineEngine.update_metrics()` updates counters used for transition criteria.
   - Discovery chaining: `_process_result()` spawns follow-up tasks (e.g., service probing) and may call `AIPayloadGenerator.generate_payload()` for exploit attempts.
7. Phase transition: `PipelineEngine.should_transition()` uses counters/timeouts/stagnation and `confidence_threshold` to advance phases.
8. Reporting & session save: findings verified/stored via `SessionManager.save()`.

## 4. Teknik yang Digunakan (Detil Implementasi)

- Recon orchestration: Uses external CLI tools (catalog in `ToolRegistry._BUILTIN_TOOLS`). Parallel async workers run tools; per-tool budgets in `TOOL_BUDGETS`.
- Deduplication: `CommandDedup._normalize()` removes output flags, redirectors, cookie flags, timestamps then MD5-hashes normalized string to deduplicate.
- Repeat blocking: Recon binaries (set in `RECON_BINARIES`) are blocked from repeating (`is_recon_repeat_blocked`).
- Throttling: `AdaptiveThrottler` per-host concurrency & delay; `release()` adapts based on `status_code` (429, 403) and `response_time`.
- WAF detection: `WAFDetector` loads header signatures and body regexes via `KnowledgeStore`; scores accumulate per evidence; threshold 0.30 used to assert detection; bypass strategies ranked via `WAF_BYPASS_WEIGHTS` + history.
- AI planning & decision: `TaskPlanner` and `DecisionEngine` call `AIRouter` (provider selection). Thinking/Planning prefer `thinking_provider`; other tasks use `primary` + fallback_chain. `DecisionEngine` ranks skills via heuristics then calls AI for choice when multiple.
- Payload generation: `AIPayloadGenerator.generate_payload()` crafts an explicit prompt for offensive payloads; `_validate_payload()` checks length and placeholder patterns only (minimal).
- False-positive handling: `FalsePositiveEngine` runs vendored regex checks and known pattern matching, then AI-assisted check (`router.generate`) when needed.

## 5. Tools & Dependencies (Mapping and rationale)

- AI SDKs: `anthropic`, `openai`, `groq`, `google-generativeai` — used by `saber/ai/*` providers for plan/think/generate/stream functions.
- Async IO & HTTP: `httpx`, `aiohttp`, `anyio`.
- Container control: `docker` Python SDK — `DockerExecutor` uses it for container lifecycle, health check, exec-run, and auto-build.
- Browser automation: `playwright` (used by other modules not exhaustively covered here).
- Vector/DB: `chromadb` referenced in config.
- Parsing & models: `pydantic`, `ruamel-yaml`, `jinja2`, `weasyprint`.
- Logging: `structlog`.
- Toolset: nmap, subfinder, amass, httpx, naabu, nuclei, sqlmap, ffuf, nikto, whatweb, dalfox, commix, etc. — template commands stored in `ToolRegistry`.
- Vendored knowledge: `saber/vendor/airecon_promax/data/*.json` (tools_meta, waf_signatures, skills keywords, verification_patterns).

## 6. Fitur Utama (Full list + cara kerja)

- Phase-driven pipeline (RECON → ANALYZE → EXPLOIT → REPORT): `PipelineEngine`.
- AI planning and re-planning: `TaskPlanner` + `AIRouter`.
- Priority queue + scoring-based scheduling: `DynamicWorkflowEngine` + `ScoringEngine`.
- Tool execution abstraction (`BaseExecutor`, `LocalExecutor`, `DockerExecutor`) with health and recovery.
- CommandGuard & safety filtering: `CommandGuard`.
- Command dedup & budgets: `CommandDedup` + `ToolBudgetTracker`.
- WAF detection + ranked bypass suggestions: `WAFDetector`.
- AI payload generation: `AIPayloadGenerator` (high-risk feature).
- False-positive detection: `FalsePositiveEngine` (patterns + AI).
- Tool alternatives & diversification: `tool_alternatives` (uses `tools_meta.json`).

## 7. Decision Logic (Rule vs AI, heuristics)

- Hybrid approach: rule-based for phase transitions, budgets, throttling; AI-based for planning, re-planning, payload generation, and final decision selection among candidate skills.
- Provider selection: `AIRouter` chooses `thinking_provider` for THINK/PLAN tasks; otherwise `primary` + `fallback_chain` is used sequentially.
- Skill ranking heuristics in `DecisionEngine`: recommended-tool bonus, keyword overlap bonus, step-match bonus, recent-skill penalty; diversify top-N then ask AI to pick.

## 8. Kelebihan & Kekurangan (Implementasi & Risiko)

- Kelebihan: modular architecture; hybrid rule+AI; vendored knowledge; throttling & dedup mitigate operational risks.
- Kekurangan & risiko:
  - `LocalExecutor` runs host subprocesses — risk if guard is bypassed.
  - `DockerExecutor` previously used unsafe defaults (`host` network, `privileged=True`) — patched to configurable safer defaults in repo.
  - `AIPayloadGenerator` can produce dangerous payloads; validation is minimal.
  - Regex-based parsing/normalization brittle; concurrency/race risk on shared mutable structures.

## 9. Potensi Pengembangan (prioritas teknis)

- Safety: centralize `CommandGuard.validate()` enforcement; require manual approval or sandbox verification for exploit-level AI payloads; default sandbox to `bridge` network and non-privileged.
- AI improvements: provider racing, caching, sandbox verification of generated payloads.
- Observability: instrument provider latencies, tokens, per-tool success rates for `ScoringEngine`.
- Performance: structured parsers for tools, offload heavy regex matching, add scaling via Redis-backed queues.

## 10. Simulasi Singkat (Mapping implementasi → langkah nyata)

- Example: `example.com` — plan generated via LLM to run `subfinder`, worker executes `subfinder` inside `DockerExecutor`, `_parse_subdomains` finds `sub.example.com`, `PipelineEngine.update_metrics` increments `subdomains`. `WAFDetector` sees `Server: cloudflare` header, ranks bypass strategies. If error traces found on an endpoint, `AIPayloadGenerator` may create an `ssti` payload which is verified by `PayloadValidator` before being saved as a finding and passed to `FalsePositiveEngine`.

---

### Actionable recommendations (short)

1. Enforce `ExecutorConfig.safe_mode` and centralize `CommandGuard.validate()` before execution.  
2. Keep Docker sandbox defaults conservative (`network_mode=bridge`, `privileged=False`), and require explicit opt-in to use host networking or privileged mode.  
3. Add human-approval gating for exploit-level AI payloads (default `allow_auto_exploit=false`).  
4. Implement structured parsers for common tools and telemetry for per-tool success rates.

---

Generated from static code review of `saber-core` on 2026-04-12. For next steps I can commit additional safety patches or create unit tests for `CommandGuard`/`CommandDedup`.
