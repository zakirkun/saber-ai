"""Ensure the SABER Docker Compose stack is running before opening the TUI."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path

from saber.config import SaberConfig

Emit = Callable[[str], None]


def _resolve_compose_from_install_tree() -> Path | None:
    """Find docker/docker-compose.yml by walking up from this module (editable / dev installs)."""
    here = Path(__file__).resolve()
    for base in [here.parent, *here.parents]:
        cand = base / "docker" / "docker-compose.yml"
        if cand.is_file():
            return cand
    return None


def resolve_compose_file(config: SaberConfig) -> Path | None:
    """Return path to docker-compose.yml, or None if not found."""
    env = (os.environ.get("SABER_DOCKER_COMPOSE") or "").strip()
    if env:
        p = Path(env).expanduser().resolve()
        if p.is_file():
            return p
    cfg = (config.docker.compose_file or "").strip()
    if cfg:
        p = Path(cfg).expanduser().resolve()
        if p.is_file():
            return p
    cwd = Path.cwd().resolve()
    for base in [cwd, *cwd.parents]:
        cand = base / "docker" / "docker-compose.yml"
        if cand.is_file():
            return cand
    return _resolve_compose_from_install_tree()


def _service_names_from_compose_ps_json(stdout: str) -> set[str]:
    """Parse `docker compose ps --format json` output (single JSON array/object or NDJSON)."""
    raw = stdout.strip()
    if not raw:
        return set()
    out: set[str] = set()

    def add_from_obj(obj: object) -> None:
        if not isinstance(obj, dict):
            return
        svc = obj.get("Service") or obj.get("service")
        if svc:
            out.add(str(svc))

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = None

    if data is not None:
        if isinstance(data, list):
            for item in data:
                add_from_obj(item)
            return out
        if isinstance(data, dict):
            add_from_obj(data)
            return out

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, list):
            for item in obj:
                add_from_obj(item)
        else:
            add_from_obj(obj)
    return out


def _compose_run(
    project_dir: Path,
    compose_basename: str,
    *args: str,
    timeout: float = 300,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", "-f", compose_basename, *args],
        cwd=str(project_dir),
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
    )


def _docker_available() -> bool:
    try:
        r = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return r.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def _expected_services(project_dir: Path, compose_basename: str) -> set[str]:
    r = _compose_run(project_dir, compose_basename, "config", "--services", timeout=60)
    if r.returncode != 0:
        return set()
    return {s.strip() for s in r.stdout.splitlines() if s.strip()}


def _running_services(project_dir: Path, compose_basename: str) -> set[str]:
    r = _compose_run(
        project_dir,
        compose_basename,
        "ps",
        "--status",
        "running",
        "--format",
        "json",
        timeout=60,
    )
    if r.returncode != 0 or not r.stdout.strip():
        return set()
    return _service_names_from_compose_ps_json(r.stdout)


def ensure_compose_stack(
    config: SaberConfig,
    emit: Emit | None = None,
) -> bool:
    """
    If compose_auto_up and a compose file is found:
    - When not all compose services are running, run `docker compose up -d`.
    Returns True if skipped (no file / disabled), stack already OK, or up succeeded.
    Returns False if Docker is missing or `up -d` failed.
    """
    if not config.docker.compose_auto_up:
        return True

    compose_path = resolve_compose_file(config)
    if compose_path is None:
        if emit:
            emit("[dim]Compose file not found; skipping stack check (set docker.compose_file or SABER_DOCKER_COMPOSE).[/dim]")
        return True

    project_dir = compose_path.parent
    compose_basename = compose_path.name

    if not _docker_available():
        if emit:
            emit("[yellow]Docker does not appear to be running; start Docker Desktop or the daemon, then retry.[/yellow]")
        return False

    expected = _expected_services(project_dir, compose_basename)
    if not expected:
        if emit:
            emit(f"[yellow]docker compose config failed in {project_dir}; check your compose file.[/yellow]")
        return False

    running = _running_services(project_dir, compose_basename)
    if expected <= running:
        if emit:
            emit(f"[dim]Docker stack OK ({len(running)}/{len(expected)} services running).[/dim]")
        return True

    if emit:
        missing = expected - running
        emit(
            f"[cyan]Starting Docker stack[/cyan] [dim]({project_dir})[/dim] "
            f"[dim]— not running:[/dim] {', '.join(sorted(missing))}"
        )

    r = _compose_run(project_dir, compose_basename, "up", "-d", timeout=600)
    if r.returncode != 0:
        err = (r.stderr or r.stdout or "").strip()[:800]
        if emit:
            emit(f"[bold red]docker compose up -d failed:[/bold red]\n{err}")
        return False

    if emit:
        emit("[green]Docker stack is up.[/green]")
    return True
