"""SkillExecutor — runs skill playbooks step-by-step via Docker."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Any

import structlog

from saber.skills.loader import SkillDefinition, SkillStep
from saber.tools.base import BaseExecutor, ExecResult
from saber.tools.toolkit import ToolRegistry

logger = structlog.get_logger()

# Fenced shell blocks in Markdown playbooks (md_* skills ship with steps=[]).
_SHELL_BLOCK_RE = re.compile(
    r"```(?:bash|sh|shell|zsh|console)\s*\r?\n(.*?)```",
    re.DOTALL | re.IGNORECASE,
)

_MAX_MARKDOWN_BLOCKS = 3
_MAX_MARKDOWN_SCRIPT_CHARS = 16_000


def _shell_blocks_from_markdown(md: str) -> list[str]:
    blocks: list[str] = []
    for m in _SHELL_BLOCK_RE.finditer(md):
        body = (m.group(1) or "").strip()
        if body:
            blocks.append(body)
        if len(blocks) >= _MAX_MARKDOWN_BLOCKS:
            break
    return blocks


def _env_preamble(variables: dict[str, str]) -> str:
    """Export common vars so playbook snippets see target context inside the container."""
    # Keep preamble minimal and avoid shell metacharacters so Host mode's CommandGuard
    # does not block execution. Avoid redirection and boolean operators.
    lines = ["cd /workspace"]
    for key, raw in variables.items():
        if raw is None or str(raw).strip() == "":
            continue
        env_key = re.sub(r"[^a-zA-Z0-9_]", "_", str(key)).upper()
        lines.append(f"export {env_key}={shlex.quote(str(raw))}")
    return "\n".join(lines) + "\n"


@dataclass
class StepResult:
    step_id: str
    tool: str
    command: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    action: str = ""


@dataclass
class SkillResult:
    skill_name: str
    success: bool = True
    steps: list[StepResult] = field(default_factory=list)
    combined_output: str = ""


def _format_step_block(step_id: str, sr: StepResult) -> str:
    """Human-readable block: step header, shell command line, stdout/stderr."""
    lines: list[str] = [f"\n--- {step_id} ---"]
    if sr.command:
        lines.append(f"$ {sr.command}")
    out = (sr.stdout or "").rstrip()
    err = (sr.stderr or "").rstrip()
    if out:
        lines.append(out)
    if err:
        lines.append("[stderr]")
        lines.append(err)
    if sr.timed_out:
        lines.append("[timed out]")
    if len(lines) == 1:
        lines.append((sr.stdout or "(no output)").strip() or "(no output)")
    elif sr.command and not out and not err and not sr.timed_out:
        lines.append("(no stdout/stderr)")
    return "\n".join(lines) + "\n"


class SkillExecutor:
    """Executes a skill's steps sequentially in the Docker sandbox."""

    def __init__(self, executor: BaseExecutor, memory_store: Any | None = None) -> None:
        self.executor = executor
        self.memory_store = memory_store

    @staticmethod
    def _parse_rag_query(raw: str, default_top_k: int = 5) -> tuple[str, int]:
        """Parse rag step args with optional `top_k=<n>` directive.

        Examples:
            "prototype pollution" -> ("prototype pollution", 5)
            "prototype pollution; top_k=8" -> ("prototype pollution", 8)
        """
        text = (raw or "").strip()
        top_k = default_top_k

        m = re.search(r"\btop_k\s*=\s*(\d+)\b", text, flags=re.IGNORECASE)
        if m:
            try:
                top_k = max(1, int(m.group(1)))
            except ValueError:
                top_k = default_top_k
            text = re.sub(r"\btop_k\s*=\s*\d+\b", "", text, flags=re.IGNORECASE).strip()

        text = re.sub(r"^[;|,\s]+", "", text)
        text = re.sub(r"[;|,\s]+$", "", text)
        return text, top_k

    def _format_rag_results(self, query: str, top_k: int, items: list[dict[str, Any]]) -> str:
        if not items:
            return f"[RAG] query='{query}' top_k={top_k}: no matches\n"

        lines = [f"[RAG] query='{query}' top_k={top_k} matches={len(items)}"]
        for idx, item in enumerate(items, start=1):
            item_id = str(item.get("id", ""))
            distance = item.get("distance", 0.0)
            snippet = str(item.get("text", "")).replace("\n", " ").strip()
            if len(snippet) > 220:
                snippet = snippet[:220] + "..."
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            typ = str(meta.get("type", "")) if meta else ""
            lines.append(
                f"{idx}. id={item_id or '-'} type={typ or '-'} distance={distance:.4f} text={snippet}"
            )
        return "\n".join(lines) + "\n"

    def _interpolate(self, template: str, variables: dict[str, str]) -> str:
        """Replace {variable} and {{variable}} placeholders in command args."""
        result = template
        for key, value in variables.items():
            if value is None:
                continue
            s = str(value)
            # {{key}} before {key} so "{{target}}" does not become "{value}".
            result = result.replace("{{" + key + "}}", s)
        for key, value in variables.items():
            if value is None:
                continue
            s = str(value)
            result = result.replace("{" + key + "}", s)
        unresolved = re.findall(r"\{(\w+)\}", result)
        if unresolved:
            logger.warning("unresolved_variables", vars=unresolved)
        return result

    async def execute(
        self,
        skill: SkillDefinition,
        variables: dict[str, str],
        tool_registry: Any = None,
    ) -> SkillResult:
        result = SkillResult(skill_name=skill.name)

        await self.executor.ensure_container()

        if not skill.steps and (skill.playbook_md or skill.thinking_hints):
            md = (skill.playbook_md or skill.thinking_hints or "").strip()
            blocks = _shell_blocks_from_markdown(md)
            if not blocks:
                # Do not dump playbook text here — output should reflect tool execution only, not doc bodies.
                result.combined_output = (
                    "[SANDBOX] No ```bash``` / ```sh``` fenced block in this playbook — nothing was run in Docker. "
                    "Add a shell fence with commands, or use a YAML skill with `steps`.\n"
                )
                result.success = False
                return result

            for i, block in enumerate(blocks):
                interpolated = self._interpolate(block, variables)
                script = _env_preamble(variables) + interpolated
                if len(script) > _MAX_MARKDOWN_SCRIPT_CHARS:
                    script = script[:_MAX_MARKDOWN_SCRIPT_CHARS] + "\n# ... saber: truncated ...\n"
                logger.info(
                    "md_playbook_docker_exec",
                    skill=skill.name,
                    block=i + 1,
                    script_chars=len(script),
                )
                exec_result = await self.executor.exec(script, timeout=900)
                step_result = StepResult(
                    step_id=f"md_shell_{i + 1}",
                    tool="markdown_playbook",
                    command=script[:400] + ("..." if len(script) > 400 else ""),
                    exit_code=exec_result.exit_code,
                    stdout=exec_result.stdout,
                    stderr=exec_result.stderr,
                    timed_out=exec_result.timed_out,
                )
                result.steps.append(step_result)

                if step_result.exit_code != 0 and not step_result.timed_out:
                    logger.warning(
                        "skill_step_failed",
                        skill=skill.name,
                        step=step_result.step_id,
                        exit_code=step_result.exit_code,
                    )

                result.combined_output += _format_step_block(step_result.step_id, step_result)

            result.success = all(s.exit_code == 0 for s in result.steps)
            return result

        for step in skill.steps:
            step_result = await self._execute_step(step, variables, tool_registry)
            result.steps.append(step_result)

            if step_result.exit_code != 0 and not step_result.timed_out and not step_result.action:
                logger.warning(
                    "skill_step_failed",
                    skill=skill.name,
                    step=step.id,
                    exit_code=step_result.exit_code,
                )

            result.combined_output += _format_step_block(step.id, step_result)

        if result.steps:
            result.success = all(s.exit_code == 0 or bool(s.action) for s in result.steps)
        else:
            result.success = False
            result.combined_output = "[SANDBOX] Skill has no steps.\n"

        return result

    async def _execute_step(
        self,
        step: SkillStep,
        variables: dict[str, str],
        tool_registry: Any = None,
    ) -> StepResult:
        raw_action = (step.action or "").strip()
        action_lower = raw_action.lower()

        if action_lower == "rag_query":
            raw_query = self._interpolate(step.args or "", variables)
            query, top_k = self._parse_rag_query(raw_query)

            if re.fullmatch(r"\{\w+\}", query):
                fallback = (
                    variables.get("target")
                    or variables.get("target_url")
                    or variables.get("target_domain")
                    or ""
                )
                query = fallback.strip() or query.strip("{}")

            if not query:
                return StepResult(
                    step_id=step.id,
                    tool="rag",
                    command="rag_query",
                    exit_code=0,
                    stdout="[RAG] Skipped: empty query\n",
                    stderr="",
                    action=raw_action,
                )

            if self.memory_store is None:
                return StepResult(
                    step_id=step.id,
                    tool="rag",
                    command=f"rag_query {query}",
                    exit_code=0,
                    stdout="[RAG] Memory store unavailable\n",
                    stderr="",
                    action=raw_action,
                )

            try:
                items = await self.memory_store.recall(query, top_k=top_k)
            except Exception as exc:
                return StepResult(
                    step_id=step.id,
                    tool="rag",
                    command=f"rag_query {query}",
                    exit_code=1,
                    stdout="",
                    stderr=f"[RAG] recall failed: {exc}",
                    action=raw_action,
                )

            return StepResult(
                step_id=step.id,
                tool="rag",
                command=f"rag_query {query}",
                exit_code=0,
                stdout=self._format_rag_results(query, top_k, items),
                stderr="",
                action=raw_action,
            )

        # `action: exec` means run tool/args in Docker; other actions are planner hints only.
        if raw_action and action_lower != "exec":
            return StepResult(
                step_id=step.id,
                tool="",
                command="",
                exit_code=0,
                stdout=f"[action:{raw_action}]",
                stderr="",
                action=raw_action,
            )

        tool = (step.tool or "").strip()
        command = tool
        if step.args:
            args = self._interpolate(step.args, variables)
            command = f"{tool} {args}".strip() if tool else args.strip()

        if tool_registry and tool:
            resolved = tool_registry.resolve_command(tool, step.args, variables)
            if resolved:
                command = resolved

        if not (command or "").strip():
            return StepResult(
                step_id=step.id,
                tool=tool,
                command="",
                exit_code=0,
                stdout="[SANDBOX] Skipped empty step (no tool/command).\n",
                stderr="",
            )

        logger.info("skill_step_exec", step=step.id, command=command[:200])
        exec_result: ExecResult = await self.executor.exec(command, timeout=step.timeout)

        return StepResult(
            step_id=step.id,
            tool=tool or "bash",
            command=command,
            exit_code=exec_result.exit_code,
            stdout=exec_result.stdout,
            stderr=exec_result.stderr,
            timed_out=exec_result.timed_out,
        )
