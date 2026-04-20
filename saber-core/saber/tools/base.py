"""BaseExecutor interface — standardises command execution for Docker and Host."""

from __future__ import annotations

from dataclasses import dataclass
from typing import AsyncIterator, Protocol, runtime_checkable


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


@runtime_checkable
class BaseExecutor(Protocol):
    """Protocol for executors (Docker, Local, etc.)."""

    async def exec(self, command: str | list[str], timeout: int | None = None) -> ExecResult:
        """Execute a command and return the result."""
        ...

    async def exec_stream(self, command: str | list[str]) -> AsyncIterator[str]:
        """Execute a command and stream output line by line."""
        ...

    async def put_file(self, local_path: str, remote_path: str) -> None:
        """Upload a file to the execution environment."""
        ...

    async def get_file(self, remote_path: str, local_path: str) -> None:
        """Download a file from the execution environment."""
        ...

    async def is_healthy(self) -> bool:
        """Check if the execution environment is ready."""
        ...
