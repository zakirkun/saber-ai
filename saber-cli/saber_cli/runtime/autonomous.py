"""Helpers for running autonomous scans inside interactive `saber start` sessions."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from saber.agent.agent_v2 import AutonomousRunner, RunConfig
from saber.agent.models_v2 import Finding as AutonomousFinding
from saber.agent.models_v2 import SharedContext as AutonomousContext
from saber.config import load_config
from saber.session import Finding as SessionFinding
from saber.session import Session, SessionManager

from saber_cli.runtime.compose_stack import ensure_compose_stack

Emit = Callable[[str], None]


AUTONOMOUS_USAGE = (
    "autonomous [target] [--mode stealth|aggressive] "
    "[--max-concurrency N] [--parallel-agents N] [--max-tasks N] "
    "[--output FILE] [--skip-compose]"
)


@dataclass
class AutonomousRunRequest:
    """Parsed autonomous-run parameters from interactive meta-command input."""

    target: str
    mode: str = "stealth"
    max_concurrency: int = 5
    parallel_agents: int = 1
    max_tasks: int = 500
    output_path: str | None = None
    skip_compose: bool = False


def _parse_positive_int(raw: str, flag: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid value for {flag}: {raw}") from exc
    if value < 1:
        raise ValueError(f"{flag} must be >= 1")
    return value


def parse_autonomous_meta_command(
    line: str,
    *,
    default_target: str | None,
) -> AutonomousRunRequest:
    """Parse `autonomous ...` command from REPL/TUI input."""

    try:
        tokens = shlex.split(line)
    except ValueError as exc:
        raise ValueError(f"Could not parse command: {exc}") from exc

    if not tokens or tokens[0].lower() != "autonomous":
        raise ValueError("Not an autonomous command")

    mode = "stealth"
    max_concurrency = 5
    parallel_agents = 1
    max_tasks = 500
    output_path: str | None = None
    skip_compose = False
    target: str | None = None

    i = 1
    while i < len(tokens):
        token = tokens[i]

        if token in {"--mode", "-m"}:
            if i + 1 >= len(tokens):
                raise ValueError("Missing value for --mode")
            mode = tokens[i + 1].strip().lower()
            if mode not in {"stealth", "aggressive"}:
                raise ValueError("--mode must be either 'stealth' or 'aggressive'")
            i += 2
            continue

        if token in {"--max-concurrency", "-c"}:
            if i + 1 >= len(tokens):
                raise ValueError("Missing value for --max-concurrency")
            max_concurrency = _parse_positive_int(tokens[i + 1], "--max-concurrency")
            i += 2
            continue

        if token in {"--parallel-agents", "-p"}:
            if i + 1 >= len(tokens):
                raise ValueError("Missing value for --parallel-agents")
            parallel_agents = _parse_positive_int(tokens[i + 1], "--parallel-agents")
            i += 2
            continue

        if token == "--max-tasks":
            if i + 1 >= len(tokens):
                raise ValueError("Missing value for --max-tasks")
            max_tasks = _parse_positive_int(tokens[i + 1], "--max-tasks")
            i += 2
            continue

        if token in {"--output", "-o"}:
            if i + 1 >= len(tokens):
                raise ValueError("Missing value for --output")
            output_path = tokens[i + 1].strip() or None
            i += 2
            continue

        if token == "--skip-compose":
            skip_compose = True
            i += 1
            continue

        if token.startswith("-"):
            raise ValueError(f"Unknown option: {token}")

        if target is not None:
            raise ValueError(f"Unexpected extra argument: {token}")
        target = token.strip()
        i += 1

    if not target:
        candidate = (default_target or "").strip()
        if not candidate:
            raise ValueError("No target set. Use `target <url>` or `autonomous <target>`.")
        target = candidate

    return AutonomousRunRequest(
        target=target,
        mode=mode,
        max_concurrency=max_concurrency,
        parallel_agents=parallel_agents,
        max_tasks=max_tasks,
        output_path=output_path,
        skip_compose=skip_compose,
    )


def _finding_key(title: str, target: str, severity: str, tool: str) -> tuple[str, str, str, str]:
    return (
        title.strip().lower(),
        target.strip().lower(),
        severity.strip().lower(),
        tool.strip().lower(),
    )


def _merge_autonomous_findings_into_session(
    session: Session,
    context: AutonomousContext,
) -> int:
    existing = {
        _finding_key(f.title, f.url, f.severity, f.tool)
        for f in session.findings
    }

    added = 0
    for finding in context.findings:
        key = _finding_key(
            finding.title,
            finding.target,
            finding.severity,
            finding.tool,
        )
        if key in existing:
            continue

        existing.add(key)
        session.findings.append(_convert_finding(finding))
        added += 1

    return added


def _convert_finding(finding: AutonomousFinding) -> SessionFinding:
    return SessionFinding(
        title=finding.title,
        description=finding.description,
        severity=finding.severity,
        evidence=finding.evidence,
        tool=finding.tool,
        url=finding.target,
        phase="AUTONOMOUS",
        verified=bool(finding.verified),
        remediation=finding.remediation,
    )


def _record_autonomous_run(
    session: Session,
    request: AutonomousRunRequest,
    context: AutonomousContext,
    report: dict[str, Any] | None,
    *,
    findings_added: int,
) -> None:
    meta = report.get("meta", {}) if isinstance(report, dict) else {}
    summary = report.get("summary", {}) if isinstance(report, dict) else {}

    runs = session.metadata.setdefault("autonomous_runs", [])
    if not isinstance(runs, list):
        runs = []
        session.metadata["autonomous_runs"] = runs

    runs.append(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": context.target or request.target,
            "mode_requested": request.mode,
            "mode_effective": str(meta.get("mode_effective", request.mode)),
            "elapsed_seconds": float(meta.get("elapsed_seconds", 0.0) or 0.0),
            "phase_history": list(summary.get("phase_history", []))
            if isinstance(summary.get("phase_history", []), list)
            else [],
            "endpoints_discovered": int(summary.get("endpoints_discovered", len(context.endpoints)) or 0),
            "findings_in_run": len(context.findings),
            "findings_added": findings_added,
            "output_path": request.output_path or "",
        }
    )

    if len(runs) > 20:
        del runs[:-20]


async def run_autonomous_in_session(
    request: AutonomousRunRequest,
    *,
    session: Session,
    session_mgr: SessionManager,
    emit: Emit,
) -> bool:
    """Execute an autonomous run and merge results into current interactive session."""

    emit("[AUTO] Starting autonomous run...")
    emit(f"[AUTO] Target: {request.target}")
    emit(f"[AUTO] Mode: {request.mode}")
    emit(f"[AUTO] Concurrency: {request.max_concurrency}")
    emit(f"[AUTO] Parallel agents: {request.parallel_agents}")

    config = load_config()
    if config.executor.type != "container":
        config = config.model_copy(deep=True)
        config.executor.type = "container"
        emit(
            "[AUTO] executor.type forced to container for autonomous mode."
        )

    if not request.skip_compose and config.docker.compose_auto_up:
        if not ensure_compose_stack(config, emit):
            emit("[AUTO] Compose stack check failed. Autonomous run aborted.")
            return False

    if request.target and request.target not in session.scope.in_scope:
        session.scope.in_scope.append(request.target)
    if not session.target:
        session.target = request.target

    run_config = RunConfig(
        target=request.target,
        mode=request.mode,
        max_concurrency=request.max_concurrency,
        parallel_agents=request.parallel_agents,
        max_tasks=request.max_tasks,
        output_path=request.output_path,
    )

    def _runner_emit(line: str) -> None:
        line = str(line)
        if not line.strip():
            return
        emit(f"[AUTO] {line}")

    runner = AutonomousRunner(run_config, config=config, on_output=_runner_emit)

    try:
        context = await runner.execute()
    except KeyboardInterrupt:
        emit("[AUTO] Run interrupted.")
        return False
    except Exception as exc:
        emit(f"[ERROR] Autonomous run failed: {exc}")
        return False

    findings_added = _merge_autonomous_findings_into_session(session, context)
    _record_autonomous_run(
        session,
        request,
        context,
        runner.last_report,
        findings_added=findings_added,
    )
    session_mgr.save(session)

    emit(
        "[AUTO] Run merged into session: "
        f"{findings_added} new finding(s), {len(context.endpoints)} endpoint(s)."
    )
    return True
