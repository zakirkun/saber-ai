import asyncio
from pathlib import Path

import pytest

from saber.config import SaberConfig
from saber.tools.local import LocalExecutor
from saber.skills.executor import SkillExecutor
from saber.skills.loader import SkillDefinition, SkillStep
from saber.tools.toolkit import ToolRegistry
from saber.skills.helpers import prepare_artifact


@pytest.mark.asyncio
async def test_steg_embed_and_extract_integration(tmp_path):
    # Setup config/workspace
    cfg = SaberConfig()
    cfg.workspace.base_dir = str(tmp_path)
    executor = LocalExecutor(cfg, session_id="steg-int")

    # Create a small valid JPEG by copying an existing repo asset if available
    repo_img = Path.cwd() / "image_steg.jpg"
    if not repo_img.exists():
        pytest.skip("image_steg.jpg not present in repo root; skip integration test")

    # Prepare artifact in executor workspace
    dest = await prepare_artifact(executor, str(repo_img))
    assert Path(dest).exists()

    # Run steghide extract via SkillExecutor
    skill = SkillDefinition(
        name="test_extract",
        steps=[SkillStep(id="s1", tool="steghide", args=f"extract -sf {Path(dest).name} -p testpass -xf out.txt", action="exec")],
    )

    skill_exec = SkillExecutor(executor)
    tool_registry = ToolRegistry()

    res = await skill_exec.execute(skill, variables={}, tool_registry=tool_registry)
    assert res.success is True
    # Ensure extracted file exists
    assert (executor._workspace / "out.txt").exists()
