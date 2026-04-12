from __future__ import annotations

from pathlib import Path
from typing import Optional

from saber.tools.base import BaseExecutor


async def prepare_artifact(executor: BaseExecutor, local_path: str, dest_name: Optional[str] = None) -> str:
    """Copy a local file into the executor workspace and return the destination path.

    Uses the executor's `put_file` API so it works for LocalExecutor and DockerExecutor.
    Returns the absolute path (as string) to the file inside the executor workspace.
    """
    dest_name = dest_name or Path(local_path).name
    await executor.put_file(local_path, dest_name)
    # Try to derive workspace location from executor (best-effort)
    workspace = getattr(executor, "_workspace", None)
    if workspace is None:
        return dest_name
    return str(Path(workspace) / dest_name)
