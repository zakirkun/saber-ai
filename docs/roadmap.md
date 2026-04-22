# Roadmap

This document outlines the planned development trajectory for SABER. Items are
grouped by milestone; priorities may shift based on community feedback.

---

## Milestone 1 — Stability and Polish (Current)

| Area | Item | Status |
|------|------|--------|
| Core | Fix remaining test failures (adaptive learning state) | In progress |
| Core | End-to-end integration test with a live Docker sandbox | Planned |
| CLI | Wire memory panel to live agent context buffer | Planned |
| CLI | Wire checklist panel to `ChecklistGenerator` output | Planned |
| CLI | Session auto-save on TUI crash / SIGINT | Planned |
| Docker | Optimise Kali image size (multi-stage build, layer squashing) | Planned |
| Docker | ARM64 (Apple Silicon) build matrix for Kali image | Planned |
| Host | Native execution option via `LocalExecutor` for interactive mode | Done |
| Host | Tool availability check via `shutil.which` at startup | Done |
| Host | In-session autonomous command (`autonomous ...` inside `saber start`) | Done |
| Docs | API reference auto-generated from docstrings (mkdocs / pdoc) | Planned |

## Milestone 2 — Enhanced Agent Intelligence

| Area | Item | Status |
|------|------|--------|
| Agent | Multi-agent collaboration — specialist agents share findings in real time | Planned |
| Agent | Automatic exploit chaining (link findings from recon → exploitation) | Planned |
| Agent | Credential-stuffing pipeline with smart deduplication | Planned |
| Agent | Improved re-planning — use tool output deltas, not just failure flags | Planned |
| Memory | Persistent cross-session knowledge graph (Neo4j or NetworkX) | Planned |
| Memory | Embedding-based finding deduplication via ChromaDB | Planned |
| AI | Support for OpenAI o3 / o4 reasoning models natively | Planned |
| AI | Google Gemini 2.5 extended thinking support | Planned |
| AI | Token budget tracking and cost estimation per session | Planned |

## Milestone 3 — Reporting and Compliance

| Area | Item | Status |
|------|------|--------|
| Report | Executive summary auto-generation with business-impact language | Planned |
| Report | CVSS 4.0 scoring integration | Planned |
| Report | OWASP Top 10 / CWE mapping in findings | Planned |
| Report | Remediation guidance auto-generated per finding | Planned |
| Report | PDF report with charts (severity distribution, timeline) | Planned |
| Compliance | PTES methodology alignment verification | Planned |
| Compliance | Export to SARIF / OWASP ZAP format for CI integration | Planned |

## Milestone 4 — Enterprise Features

| Area | Item | Status |
|------|------|--------|
| Auth | Multi-user support with role-based access (operator, reviewer, admin) | Planned |
| API | REST API server mode (`saber serve`) for programmatic access | Planned |
| API | Webhook notifications (Slack, Teams, email) on finding discovery | Planned |
| Infra | Kubernetes Helm chart for distributed SABER deployment | Planned |
| Infra | Remote Docker sandbox management (SSH tunnels) | Planned |
| TUI | Web-based UI (Textual-web) for browser access | Planned |
| TUI | Session replay — replay a completed session step-by-step | Planned |

## Milestone 5 — Community and Ecosystem

| Area | Item | Status |
|------|------|--------|
| Skills | Public skill marketplace with versioning and reviews | Planned |
| Skills | Skill auto-generation from CVE descriptions | Planned |
| Plugins | Plugin system for third-party tool integrations | Planned |
| Plugins | MCP (Model Context Protocol) server for external AI agents | Planned |
| Community | Contribution guide and skill authoring tutorial | Planned |
| Community | Pre-built Docker images on GitHub Container Registry | Planned |

---

## Non-Goals

The following are explicitly out of scope for the foreseeable future:

- **Weaponisation** — SABER will not ship zero-day exploits or attack payloads
  beyond publicly documented PoC references.
- **Unsupervised offensive operations** — while in-session autonomous execution
  execution, it enforces strict safeguards (task limits, depth limits, runtime
  timeouts, and `CommandGuard`). Fully uncontrolled attack mode without any
  safety mechanisms is not supported.
- **Commercial licensing** — the project remains MIT-licensed and open source.
