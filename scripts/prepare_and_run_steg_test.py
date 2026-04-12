#!/usr/bin/env python3
"""Prepare artifact in executor workspace and run steghide extract via SkillExecutor.

Usage: run from repo root using the project's venv python interpreter.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

from saber.config import load_config
from saber.skills.executor import SkillExecutor
from saber.skills.loader import SkillDefinition, SkillStep
from saber.tools.local import LocalExecutor
from saber.tools.toolkit import ToolRegistry

from saber.skills.helpers import prepare_artifact


async def main():
    cfg = load_config()
    executor = LocalExecutor(cfg, session_id="steg-prepare-test")
    await executor.ensure_container()

    src = Path("image_steg.jpg")
    if not src.exists():
        print("image_steg.jpg not found in repo root; place a JPEG named image_steg.jpg and retry")
        return 1

    dest = await prepare_artifact(executor, str(src))
    print("copied artifact to:", dest)

    # Build a simple skill to extract the secret non-interactively
    skill = SkillDefinition(
        name="extract_steg_via_skill",
        steps=[
            SkillStep(
                id="s1",
                tool="steghide",
                args=f"extract -sf {Path(dest).name} -p testpass -xf extracted_by_script.txt",
                action="exec",
            )
        ],
    )

    skill_exec = SkillExecutor(executor)
    tool_registry = ToolRegistry()

    res = await skill_exec.execute(skill, variables={}, tool_registry=tool_registry)
    print("success:", res.success)
    print("combined_output:\n", res.combined_output)
    print("workspace files:", os.listdir(str(executor._workspace)))
    if (Path(executor._workspace) / "extracted_by_script.txt").exists():
        print("extracted file contents:")
        print((Path(executor._workspace) / "extracted_by_script.txt").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
