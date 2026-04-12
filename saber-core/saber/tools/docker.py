"""DockerExecutor — manages the Kali Linux sandbox with health monitoring and recovery."""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator

import structlog

from saber.config import SaberConfig

logger = structlog.get_logger()

_CONTAINER_GONE_MARKERS = [
    "oom",
    "is not running",
    "no such container",
    "container is restarting",
    "broken pipe",
    "connection reset",
    "docker daemon",
    "api error",
    "removal of container",
]


@dataclass
class HealthStatus:
    healthy: bool = True
    container_running: bool = True
    consecutive_failures: int = 0
    last_error: str = ""
    recovery_count: int = 0


from saber.tools.base import BaseExecutor, ExecResult


class DockerExecutor(BaseExecutor):
    """Manages the Kali Linux container for tool execution with health monitoring."""

    HEALTH_CHECK_ATTEMPTS = 5
    MAX_RECOVERY_BACKOFF = 30

    def __init__(self, config: SaberConfig, session_id: str) -> None:
        self.config = config
        self.session_id = session_id
        self.image = config.docker.kali_image
        self.container_name = config.docker.container_name
        self.timeout = config.docker.command_timeout
        self._workspace = Path(config.workspace.base_dir).expanduser() / session_id
        self._client: Any = None
        self._container: Any = None
        self._health = HealthStatus()
        self._recovery_lock = asyncio.Lock()
        self._consecutive_recovery_failures = 0

    def _get_client(self) -> Any:
        if self._client is None:
            import docker
            self._client = docker.from_env()
        return self._client

    def _resolve_build_context(self) -> Path | None:
        """Directory passed to `docker build` (contains Dockerfile)."""
        dockerfile = self.config.docker.dockerfile or "Dockerfile"
        env = (os.environ.get("SABER_DOCKER_BUILD_CONTEXT") or "").strip()
        if env:
            p = Path(env).expanduser().resolve()
            if (p / dockerfile).is_file():
                return p
        cfg = (self.config.docker.build_context or "").strip()
        if cfg:
            p = Path(cfg).expanduser().resolve()
            if p.is_dir() and (p / dockerfile).is_file():
                return p
        cwd = Path.cwd().resolve()
        for base in [cwd, *cwd.parents]:
            candidate = base / "docker" / "containers"
            if (candidate / dockerfile).is_file():
                return candidate
        return None

    async def _ensure_image(self, client: Any) -> None:
        """Build sandbox image when auto_build is on and the image is missing locally."""
        if not self.config.docker.auto_build:
            return
        import docker.errors

        try:
            await asyncio.to_thread(client.images.get, self.image)
            return
        except docker.errors.ImageNotFound:
            pass
        except Exception as exc:
            logger.warning("docker_image_lookup_failed", image=self.image, error=str(exc)[:200])
            return

        ctx = self._resolve_build_context()
        if ctx is None:
            logger.warning(
                "docker_auto_build_skipped",
                image=self.image,
                reason="build_context_not_found",
                hint="Set docker.build_context or SABER_DOCKER_BUILD_CONTEXT to docker/containers",
            )
            return

        logger.info("docker_image_build_started", context=str(ctx), tag=self.image)

        def _build_sync() -> None:
            last_error = ""
            for chunk in client.api.build(
                path=str(ctx),
                dockerfile=self.config.docker.dockerfile,
                tag=self.image,
                rm=True,
                decode=True,
            ):
                if not isinstance(chunk, dict):
                    continue
                if "error" in chunk:
                    last_error = str(chunk["error"])
                    break
                if "stream" in chunk and chunk["stream"]:
                    line = str(chunk["stream"]).rstrip()
                    if line and ("Step " in line or "Successfully" in line):
                        logger.info("docker_build", line=line[:300])
            if last_error:
                raise RuntimeError(last_error)

        await asyncio.to_thread(_build_sync)
        logger.info("docker_image_build_finished", image=self.image)

    async def ensure_container(self) -> None:
        """Start or connect to the sandbox container with health checks."""
        import docker.errors

        client = self._get_client()

        # Prefer an already-created container (e.g. `docker compose up`) even when the
        # local tag `kali_image` differs from Compose's project image name — avoids redundant builds.
        try:
            self._container = await asyncio.to_thread(
                client.containers.get, self.container_name
            )
            if self._container.status != "running":
                await asyncio.to_thread(self._container.start)
                logger.info("container_started", name=self.container_name)
            await self._health_check()
            return
        except docker.errors.NotFound:
            pass

        await self._ensure_image(client)

        try:
            self._container = await asyncio.to_thread(
                client.containers.get, self.container_name
            )
            if self._container.status != "running":
                await asyncio.to_thread(self._container.start)
                logger.info("container_started", name=self.container_name)
        except docker.errors.NotFound:
            volumes = {
                str(self._workspace): {"bind": "/workspace", "mode": "rw"},
            }
            
            # Auto-mount custom tools if absolute path is set
            ppmap_host_path = self.config.custom_tools.ppmap_path
            if ppmap_host_path and os.path.isabs(ppmap_host_path):
                volumes[ppmap_host_path] = {"bind": "/tools/ppmap", "mode": "ro"}

            self._container = await asyncio.to_thread(
                client.containers.run,
                self.image,
                name=self.container_name,
                detach=True,
                tty=True,
                stdin_open=True,
                volumes=volumes,
                network_mode=getattr(self.config.docker, "network_mode", "bridge"),
                privileged=getattr(self.config.docker, "privileged", False),
            )
            logger.info("container_created", name=self.container_name, image=self.image)

        await self._health_check()

    async def _health_check(self) -> None:
        """Run consecutive health checks to verify container readiness."""
        passes = 0
        for attempt in range(self.HEALTH_CHECK_ATTEMPTS):
            try:
                result = await asyncio.to_thread(
                    self._container.exec_run, ["echo", "healthcheck"], demux=True
                )
                if result.exit_code == 0:
                    passes += 1
                    if passes >= 3:
                        self._health.healthy = True
                        self._health.container_running = True
                        self._health.consecutive_failures = 0
                        logger.info("health_check_passed", attempts=attempt + 1)
                        return
                else:
                    passes = 0
            except Exception as exc:
                passes = 0
                logger.warning("health_check_fail", attempt=attempt, error=str(exc)[:100])
            await asyncio.sleep(0.5)

        self._health.healthy = False
        logger.error("health_check_failed_all", attempts=self.HEALTH_CHECK_ATTEMPTS)

    def _is_container_gone(self, error: str) -> bool:
        error_lower = error.lower()
        return any(marker in error_lower for marker in _CONTAINER_GONE_MARKERS)

    async def _log_postmortem(self) -> str:
        """Inspect container state after a crash."""
        if not self._container:
            return "No container reference"
        try:
            await asyncio.to_thread(self._container.reload)
            state = self._container.attrs.get("State", {})
            exit_code = state.get("ExitCode", -1)
            oom = state.get("OOMKilled", False)
            status = state.get("Status", "unknown")

            cause = "unknown"
            if oom:
                cause = "OOM killed"
            elif exit_code == 137:
                cause = "Killed (SIGKILL / OOM)"
            elif exit_code == 139:
                cause = "Segmentation fault"
            elif exit_code == 143:
                cause = "Terminated (SIGTERM)"

            msg = f"Postmortem: status={status}, exit_code={exit_code}, cause={cause}"
            logger.error("container_postmortem", status=status, exit_code=exit_code, cause=cause, oom=oom)
            return msg
        except Exception as exc:
            return f"Postmortem failed: {exc}"

    async def _auto_recover(self) -> bool:
        """Attempt to recover the container with exponential backoff."""
        async with self._recovery_lock:
            backoff = min(
                self.MAX_RECOVERY_BACKOFF,
                2 ** self._consecutive_recovery_failures,
            )
            logger.warning(
                "container_recovery_attempt",
                failures=self._consecutive_recovery_failures,
                backoff=backoff,
            )
            await asyncio.sleep(backoff)

            try:
                postmortem = await self._log_postmortem()
                logger.info("recovery_postmortem", info=postmortem)

                if self._container:
                    try:
                        await asyncio.to_thread(self._container.remove, force=True)
                    except Exception:
                        pass

                self._container = None
                await self.ensure_container()
                self._health.recovery_count += 1
                self._consecutive_recovery_failures = 0
                logger.info("container_recovered", total_recoveries=self._health.recovery_count)
                return True
            except Exception as exc:
                self._consecutive_recovery_failures += 1
                self._health.healthy = False
                logger.error("recovery_failed", error=str(exc), failures=self._consecutive_recovery_failures)
                return False

    async def exec(self, command: str | list[str], timeout: int | None = None) -> ExecResult:
        """Execute a command inside the Kali sandbox container (never on the host)."""
        is_list = isinstance(command, list)
        if is_list:
            args = [str(a) for a in command if a]
            if not args:
                return ExecResult(exit_code=0, stdout="", stderr="")
            stripped = " ".join(args)
            exec_cmd = args
        else:
            stripped = (command or "").strip()
            if not stripped:
                logger.info("docker_exec_skipped", reason="empty_command")
                return ExecResult(
                    exit_code=0,
                    stdout="[SANDBOX] Empty command skipped (nothing sent to Docker).\n",
                    stderr="",
                )
            # Legacy shell wrapped execution
            exec_cmd = ["bash", "-lc", stripped]

        if self._container is None:
            await self.ensure_container()

        effective_timeout = timeout or self.timeout
        logger.info("docker_exec", command=stripped[:200], timeout=effective_timeout, structured=is_list)

        try:
            result = await asyncio.wait_for(
                asyncio.to_thread(
                    self._container.exec_run,
                    exec_cmd,
                    workdir="/workspace",
                    demux=True,
                ),
                timeout=effective_timeout,
            )

            stdout = (result.output[0] or b"").decode("utf-8", errors="replace")
            stderr = (result.output[1] or b"").decode("utf-8", errors="replace")

            self._health.consecutive_failures = 0
            self._health.last_error = ""
            return ExecResult(exit_code=result.exit_code, stdout=stdout, stderr=stderr)

        except asyncio.TimeoutError:
            logger.warning("docker_exec_timeout", command=stripped[:100])
            self._health.consecutive_failures += 1
            return ExecResult(exit_code=-1, stdout="", stderr="Command timed out", timed_out=True)

        except Exception as exc:
            error_str = str(exc)
            self._health.consecutive_failures += 1
            self._health.last_error = error_str

            if self._is_container_gone(error_str):
                logger.error("container_gone_detected", error=error_str[:200])
                self._health.healthy = False
                self._health.container_running = False

                recovered = await self._auto_recover()
                if recovered:
                    return await self.exec(command, timeout)
                return ExecResult(exit_code=-2, stdout="", stderr=f"Container lost and recovery failed: {error_str}")

            return ExecResult(exit_code=-1, stdout="", stderr=error_str)

    async def exec_stream(self, command: str | list[str]) -> AsyncIterator[str]:
        """Execute a command inside the container and stream output."""
        is_list = isinstance(command, list)
        if is_list:
            exec_cmd = [str(a) for a in command if a]
            if not exec_cmd:
                return
        else:
            stripped = (command or "").strip()
            if not stripped:
                return
            exec_cmd = ["bash", "-lc", stripped]

        if self._container is None:
            await self.ensure_container()

        exec_handle = await asyncio.to_thread(
            self._container.client.api.exec_create,
            self._container.id,
            exec_cmd,
            workdir="/workspace",
        )

        output = await asyncio.to_thread(
            self._container.client.api.exec_start,
            exec_handle["Id"],
            stream=True,
        )

        for chunk in output:
            text = chunk.decode("utf-8", errors="replace")
            for line in text.splitlines(keepends=True):
                yield line

    async def put_file(self, local_path: str, remote_path: str) -> None:
        import io
        import tarfile

        local = Path(local_path)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            tar.add(str(local), arcname=Path(remote_path).name)
        buf.seek(0)

        parent = str(Path(remote_path).parent)
        await asyncio.to_thread(self._container.put_archive, parent, buf)

    async def get_file(self, remote_path: str, local_path: str) -> None:
        import io
        import tarfile

        stream, _ = await asyncio.to_thread(
            self._container.get_archive, remote_path
        )
        buf = io.BytesIO()
        for chunk in stream:
            buf.write(chunk)
        buf.seek(0)

        with tarfile.open(fileobj=buf) as tar:
            members = tar.getmembers()
            if members:
                f = tar.extractfile(members[0])
                if f:
                    Path(local_path).parent.mkdir(parents=True, exist_ok=True)
                    Path(local_path).write_bytes(f.read())

    async def install_tool(self, tool_name: str) -> ExecResult:
        return await self.exec(f"apt-get install -y {tool_name}", timeout=300)

    async def reset(self) -> None:
        if self._container:
            try:
                await asyncio.to_thread(self._container.stop)
                await asyncio.to_thread(self._container.remove)
            except Exception as exc:
                logger.warning("container_reset_error", error=str(exc))
            self._container = None
        self._health = HealthStatus()

    async def is_running(self) -> bool:
        if self._container is None:
            return False
        try:
            await asyncio.to_thread(self._container.reload)
            return self._container.status == "running"
        except Exception:
            return False

    async def is_healthy(self) -> bool:
        if not self._health.healthy or self._health.consecutive_failures >= 3:
            if not await self.is_running():
                recovered = await self._auto_recover()
                return recovered
            await self._health_check()
        return self._health.healthy

    def get_health_status(self) -> HealthStatus:
        return self._health
