import asyncio
from pathlib import Path

import pytest

from saber.config import SaberConfig
from saber.tools.local import LocalExecutor
from saber.skills.helpers import prepare_artifact


@pytest.mark.asyncio
async def test_prepare_artifact_copies_to_workspace(tmp_path):
    cfg = SaberConfig()
    cfg.workspace.base_dir = str(tmp_path)
    executor = LocalExecutor(cfg, session_id="test-prepare")

    # Create a small temp file to copy
    src = tmp_path / "secret.txt"
    src.write_text("SAMPLE-SECRET")

    dest_path = await prepare_artifact(executor, str(src))
    # Check the file exists in executor workspace
    workspace = executor._workspace
    assert (workspace / src.name).exists()
    assert Path(dest_path).name == src.name


@pytest.mark.asyncio
async def test_prepare_artifact_idempotent(tmp_path):
    cfg = SaberConfig()
    cfg.workspace.base_dir = str(tmp_path)
    executor = LocalExecutor(cfg, session_id="test-prepare-2")

    src = tmp_path / "file.txt"
    src.write_text("data")

    p1 = await prepare_artifact(executor, str(src))
    p2 = await prepare_artifact(executor, str(src))
    assert p1 == p2
    assert (executor._workspace / "file.txt").read_text() == "data"
