"""SkillExecutor — runs skill playbooks step-by-step via Docker."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import structlog

from saber.skills.loader import SkillDefinition, SkillStep
from saber.tools.docker import DockerExecutor, ExecResult

logger = structlog.get_logger()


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


class SkillExecutor:
    """Executes a skill's steps sequentially in the Docker sandbox."""

    def __init__(self, docker: DockerExecutor) -> None:
        self.docker = docker

    def _interpolate(self, template: str, variables: dict[str, str]) -> str:
        """Replace {variable} placeholders in command args."""
        result = template
        for key, value in variables.items():
            result = result.replace(f"{{{key}}}", value)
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

        for step in skill.steps:
            step_result = await self._execute_step(step, variables, tool_registry)
            result.steps.append(step_result)

            if step_result.exit_code != 0 and not step_result.timed_out:
                logger.warning(
                    "skill_step_failed",
                    skill=skill.name,
                    step=step.id,
                    exit_code=step_result.exit_code,
                )

            if step_result.stdout:
                result.combined_output += f"\n--- {step.id} ---\n{step_result.stdout}\n"

        result.success = all(s.exit_code == 0 for s in result.steps)
        return result

    async def _execute_step(
        self,
        step: SkillStep,
        variables: dict[str, str],
        tool_registry: Any = None,
    ) -> StepResult:
        if step.action:
            return StepResult(
                step_id=step.id,
                tool="",
                command="",
                exit_code=0,
                stdout=f"[action:{step.action}]",
                stderr="",
                action=step.action,
            )

        command = step.tool
        if step.args:
            args = self._interpolate(step.args, variables)
            command = f"{step.tool} {args}"

        if tool_registry:
            resolved = tool_registry.resolve_command(step.tool, step.args, variables)
            if resolved:
                command = resolved

        logger.info("skill_step_exec", step=step.id, command=command[:200])
        exec_result: ExecResult = await self.docker.exec(command, timeout=step.timeout)

        return StepResult(
            step_id=step.id,
            tool=step.tool,
            command=command,
            exit_code=exec_result.exit_code,
            stdout=exec_result.stdout,
            stderr=exec_result.stderr,
            timed_out=exec_result.timed_out,
        )
