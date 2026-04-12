"""LocalExecutor — direct command execution on the host machine."""

from __future__ import annotations

import asyncio
import os
import signal
from pathlib import Path
from typing import AsyncIterator

import structlog

from saber.config import SaberConfig
from saber.tools.base import BaseExecutor, ExecResult
from saber.tools.guard import CommandGuard

logger = structlog.get_logger()


class LocalExecutor(BaseExecutor):
    """Executes commands directly on the host system (Kali Linux)."""

    def __init__(self, config: SaberConfig, session_id: str) -> None:
        self.config = config
        self.session_id = session_id
        self.timeout = config.docker.command_timeout # Reuse timeout config for now
        self._workspace = Path(config.workspace.base_dir).expanduser() / session_id
        self._workspace.mkdir(parents=True, exist_ok=True)

    async def exec(self, command: str | list[str], timeout: int | None = None) -> ExecResult:
        """Execute a command via asyncio subprocess."""
        is_list = isinstance(command, list)
        if is_list:
            args = [str(a) for a in command if a]
            if not args:
                return ExecResult(exit_code=0, stdout="", stderr="")
            stripped = " ".join(args)
        else:
            stripped = (command or "").strip()
            if not stripped:
                return ExecResult(exit_code=0, stdout="", stderr="")

        effective_timeout = timeout or self.timeout
        logger.info("local_exec", command=stripped[:200], timeout=effective_timeout, structured=is_list)

        # Enforce CommandGuard for host execution to prevent unsafe commands
        try:
            guard = CommandGuard(self.config.executor)
            guard.validate(command)
        except Exception as exc:
            logger.warning("local_exec_blocked_by_guard", error=str(exc))
            return ExecResult(exit_code=-1, stdout="", stderr=f"Command blocked by guard: {exc}")

        try:
            if is_list:
                process = await asyncio.create_subprocess_exec(
                    command[0],
                    *command[1:],
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=str(self._workspace),
                    preexec_fn=os.setsid
                )
            else:
                process = await asyncio.create_subprocess_shell(
                    stripped,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=str(self._workspace),
                    preexec_fn=os.setsid
                )

            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    process.communicate(),
                    timeout=effective_timeout
                )
                stdout = stdout_bytes.decode("utf-8", errors="replace")
                stderr = stderr_bytes.decode("utf-8", errors="replace")
                exit_code = process.returncode or 0
                return ExecResult(exit_code=exit_code, stdout=stdout, stderr=stderr)

            except asyncio.TimeoutError:
                # Kill the whole process group
                try:
                    os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                except (ProcessLookupError, AttributeError):
                    pass
                logger.warning("local_exec_timeout", command=stripped[:100])
                return ExecResult(exit_code=-1, stdout="", stderr="Command timed out", timed_out=True)

        except Exception as exc:
            logger.error("local_exec_error", error=str(exc))
            return ExecResult(exit_code=-1, stdout="", stderr=str(exc))

    async def exec_stream(self, command: str | list[str]) -> AsyncIterator[str]:
        """Execute a command and stream output."""
        is_list = isinstance(command, list)
        if is_list:
            args = [str(a) for a in command if a]
            if not args:
                return
            stripped = " ".join(args)
        else:
            stripped = (command or "").strip()
            if not stripped:
                return

        try:
            # Enforce CommandGuard for streamed host execution
            guard = CommandGuard(self.config.executor)
            guard.validate(command)
        except Exception as exc:
            logger.warning("local_stream_blocked_by_guard", error=str(exc))
            yield f"[BLOCKED] Command blocked by guard: {exc}\n"
            return
            if is_list:
                process = await asyncio.create_subprocess_exec(
                    command[0],
                    *command[1:],
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    cwd=str(self._workspace),
                    preexec_fn=os.setsid
                )
            else:
                process = await asyncio.create_subprocess_shell(
                    stripped,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    cwd=str(self._workspace),
                    preexec_fn=os.setsid
                )

            try:
                while True:
                    line = await process.stdout.readline() # type: ignore
                    if not line:
                        break
                    yield line.decode("utf-8", errors="replace")
            except Exception as exc:
                logger.error("local_stream_error", error=str(exc))
                yield f"[ERROR] {exc}\n"
            finally:
                if process.returncode is None:
                    try:
                        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                    except (ProcessLookupError, AttributeError):
                        pass
        except Exception as exc:
            logger.error("local_spawn_error", error=str(exc))
            yield f"[ERROR] Failed to spawn: {exc}\n"

    async def put_file(self, local_path: str, remote_path: str) -> None:
        """In local mode, this is just a file copy or symlink."""
        import shutil
        dest = self._workspace / Path(remote_path).name
        # If it's already there or path is absolute and outside workspace
        # we might need to be careful. But for now, we follow the workspace pattern.
        if Path(local_path).resolve() == dest.resolve():
            return
        await asyncio.to_thread(shutil.copy2, local_path, dest)

    async def get_file(self, remote_path: str, local_path: str) -> None:
        """In local mode, this is just a file copy."""
        import shutil
        src = self._workspace / Path(remote_path).name
        if src.resolve() == Path(local_path).resolve():
            return
        await asyncio.to_thread(shutil.copy2, src, local_path)

    async def is_healthy(self) -> bool:
        """Host mode is 'healthy' if the workspace is accessible."""
        return self._workspace.is_dir()

    async def ensure_container(self) -> None:
        """Compatibility shim: DockerExecutor exposes `ensure_container()`.
        For LocalExecutor (host mode) this is a no-op but kept for API parity.
        """
        logger.debug("local_ensure_container_noop", workspace=str(self._workspace))
        return None
