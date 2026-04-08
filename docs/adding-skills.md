# Adding Skills

Skills are reusable playbooks that encode domain expertise. SABER supports two
skill formats: **YAML** (structured, machine-readable) and **Markdown** (human-
friendly prose, compatible with the airecon-skills convention).

---

## Quick Start

1. Create a YAML file under `~/.saber/skills/` (or `saber-core/saber/skills/builtin/`
   for built-in skills).
2. Define the metadata, inputs, tools, and steps.
3. Restart SABER — the `SkillRegistry` loads all skills on startup.

---

## YAML Skill Format

```yaml
# ~/.saber/skills/my_xss_scanner.yaml
name: xss_scanner
version: "1.0"
description: Automated XSS detection pipeline using dalfox and manual verification.
author: Your Name
tags: [xss, web, injection]
keywords: [xss, cross-site scripting, reflected, stored, dom]
phase: EXPLOIT
modes: [PENTEST, BUG_BOUNTY, CTF]

inputs:
  - name: target_url
    description: The URL to test for XSS vulnerabilities.
    required: true
  - name: crawl_depth
    description: How many levels deep to crawl before testing.
    required: false
    default: "2"

tools:
  - dalfox
  - katana
  - httpx

steps:
  - id: crawl
    description: Crawl the target to discover injectable endpoints.
    tool: katana
    action: exec
    args: "katana -u {{target_url}} -d {{crawl_depth}} -jc -o /workspace/output/endpoints.txt"
    timeout: 120

  - id: probe
    description: Verify that discovered endpoints are alive.
    tool: httpx
    action: exec
    args: "httpx -l /workspace/output/endpoints.txt -mc 200,301,302 -o /workspace/output/live.txt"
    timeout: 60
    condition: "file_exists:/workspace/output/endpoints.txt"

  - id: scan
    description: Run dalfox against live endpoints.
    tool: dalfox
    action: exec
    args: "dalfox file /workspace/output/live.txt --silence --output /workspace/output/xss_results.json"
    timeout: 300
    condition: "file_exists:/workspace/output/live.txt"

thinking_hints:
  - "Focus on reflected and stored XSS; DOM-based requires browser context."
  - "If WAF blocks payloads, consider encoding bypasses from WAFDetector."

fp_rules:
  - pattern: "alert(1)"
    action: verify
  - pattern: "Not Vulnerable"
    action: discard
```

### Field Reference

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Unique identifier for the skill |
| `version` | string | Yes | Semantic version |
| `description` | string | Yes | Human-readable summary |
| `author` | string | No | Skill author |
| `tags` | list[str] | No | Categorisation tags |
| `keywords` | list[str] | Yes | Keywords used by `SkillRegistry` for lookup |
| `phase` | string | Yes | Primary phase (RECON, ANALYZE, EXPLOIT, …) |
| `modes` | list[str] | No | Applicable operation modes; empty = all |
| `inputs` | list[Input] | No | User-configurable parameters |
| `tools` | list[str] | No | Tools required (informational) |
| `steps` | list[Step] | Yes | Ordered execution steps |
| `thinking_hints` | list[str] | No | Injected into AI context during planning |
| `fp_rules` | list[FPRule] | No | False-positive patterns and actions |

### Step Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `id` | string | Yes | Unique step identifier |
| `description` | string | Yes | What this step does |
| `tool` | string | Yes | Tool to invoke |
| `action` | string | Yes | Action type (`exec`, `file_read`, `file_write`) |
| `args` | string | Yes | Command or arguments (supports `{{variable}}` substitution) |
| `timeout` | int | No | Maximum execution time in seconds |
| `condition` | string | No | Pre-condition (e.g. `file_exists:/path`) |

---

## Markdown Skill Format

Markdown playbooks follow the airecon-skills convention and are loaded by
`skills/md_loader.py`. They are placed under
`saber-core/saber/skills/community/airecon_skills/` or `~/.saber/skills/`.

```markdown
# SQL Injection Testing

## Description
Comprehensive SQL injection testing methodology using sqlmap and manual techniques.

## Phase
EXPLOIT

## Tags
sqli, injection, database

## Keywords
sql injection, sqli, union, blind, error-based, time-based

## Tools
- sqlmap
- ghauri

## Steps

### 1. Identify injection points
Run a crawl with katana or manually identify parameters from Caido proxy logs.

### 2. Automated scan
```bash
sqlmap -u "{{target_url}}" --batch --level=3 --risk=2 --output-dir=/workspace/output/sqli/
```

### 3. Manual verification
Confirm findings with manual payloads to rule out false positives.

## Thinking Hints
- Always check for WAF before running sqlmap; use `--tamper` scripts if detected.
- Time-based blind SQLi is slow but reliable when UNION and error-based fail.
```

The Markdown loader extracts metadata from headings and maps the document to the
same `SkillDefinition` model used by YAML skills.

---

## Skill Loading Order

The `SkillRegistry` loads skills in the following order (later entries override
earlier ones if names collide):

1. **Built-in** — `saber-core/saber/skills/builtin/*.yaml`
2. **Community** — `saber-core/saber/skills/community/**/*.md`
3. **User** — `~/.saber/skills/*.yaml` and `~/.saber/skills/*.md`

---

## Testing a Skill

You can validate a skill file without running a full session:

```python
from saber.skills.loader import SkillLoader

skill = SkillLoader.load_file("path/to/my_skill.yaml")
print(skill.name, len(skill.steps), "steps")

for step in skill.steps:
    print(f"  {step.id}: {step.tool} — {step.description}")
```

To execute a skill inside a running session, type its keywords in the TUI:

```
run xss scan on https://example.com
```

The `DecisionEngine` will match the objective to the `xss_scanner` skill via
keyword overlap and execute it step-by-step.

---

## Best Practices

1. **One skill, one vulnerability class.** Keep skills focused; combine them
   through the agent planner rather than creating monolithic playbooks.
2. **Always include `thinking_hints`.** They significantly improve the AI's
   ability to adapt the skill to edge cases.
3. **Add `fp_rules`** for tools known to produce false positives (e.g. Nuclei
   informational templates).
4. **Use `condition` guards** so that steps fail gracefully when prior steps
   produce no output.
5. **Pin tool versions** in the `description` if the command syntax is
   version-sensitive.
