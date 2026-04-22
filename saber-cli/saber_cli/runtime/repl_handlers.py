"""Shared meta-commands for Textual and plain REPL (target, autonomous, spawn, ...)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from saber.agent.controller import AgentController
    from saber.session import Session, SessionManager
    from saber_cli.runtime.autonomous import AutonomousRunRequest


@dataclass
class ReplMetaResult:
    """Whether the line was consumed without sending to the agent."""

    handled: bool
    should_quit: bool = False
    #: When set, caller should clear the output (TUI log or terminal).
    clear_screen: bool = False
    #: Parsed autonomous request to run in current interactive session.
    autonomous_request: "AutonomousRunRequest | None" = None


Emit = Callable[[str], None]


async def handle_repl_meta_line(
    raw_line: str,
    session: Session,
    session_mgr: SessionManager,
    controller: AgentController,
    emit: Emit,
) -> ReplMetaResult:
    """Handle local commands; return handled=False to run as agent objective."""
    line = raw_line.strip()
    cmd_lower = line.lower()

    if not line:
        return ReplMetaResult(handled=True)

    if cmd_lower in ("exit", "quit", "q"):
        emit("Saving session and exiting...")
        session_mgr.save(session)
        return ReplMetaResult(handled=True, should_quit=True)

    if cmd_lower == "clear":
        return ReplMetaResult(handled=True, clear_screen=True)

    if cmd_lower.startswith("target "):
        session.target = line[7:].strip()
        if session.target and session.target not in session.scope.in_scope:
            session.scope.in_scope.append(session.target)
        session_mgr.save(session)
        emit(f"Target set to: {session.target}")
        return ReplMetaResult(handled=True)

    if cmd_lower.startswith("mode "):
        session.mode = line[5:].strip().upper()
        session_mgr.save(session)
        emit(f"Mode set to: {session.mode}")
        return ReplMetaResult(handled=True)

    if cmd_lower == "autonomous" or cmd_lower.startswith("autonomous "):
        from saber_cli.runtime.autonomous import (
            AUTONOMOUS_USAGE,
            parse_autonomous_meta_command,
        )

        try:
            req = parse_autonomous_meta_command(
                line,
                default_target=session.target,
            )
        except ValueError as exc:
            emit(f"[ERROR] {exc}")
            emit(f"Usage: {AUTONOMOUS_USAGE}")
            return ReplMetaResult(handled=True)

        return ReplMetaResult(
            handled=True,
            autonomous_request=req,
        )

    if cmd_lower == "status":
        emit(f"Session: {session.id}")
        emit(f"Target: {session.target}")
        emit(f"Mode: {session.mode}")
        emit(f"Phase: {session.current_phase.value}")
        emit(f"Iteration: {session.iteration}")
        emit(f"Findings: {len(session.findings)}")

        usage = session.metadata.get("token_usage") if isinstance(session.metadata, dict) else None
        if isinstance(usage, dict):
            total = int(usage.get("total_tokens", 0) or 0)
            calls = int(usage.get("calls", 0) or 0)
            emit(f"Tokens: {total} ({calls} AI calls)")

            provider_stats = usage.get("by_provider")
            if isinstance(provider_stats, dict) and provider_stats:
                top = sorted(
                    provider_stats.items(),
                    key=lambda kv: int((kv[1] or {}).get("tokens", 0)),
                    reverse=True,
                )[:3]
                summary = ", ".join(
                    f"{name}:{int((stats or {}).get('tokens', 0))}" for name, stats in top
                )
                if summary:
                    emit(f"Token providers: {summary}")

        cognition = session.metadata.get("cognition") if isinstance(session.metadata, dict) else None
        if isinstance(cognition, dict):
            for key, label in (
                ("plan", "Plan"),
                ("deep_think", "DeepThink"),
                ("research", "Research"),
            ):
                slot = cognition.get(key)
                if not isinstance(slot, dict):
                    continue
                text = " ".join(str(slot.get("text", "")).split())
                if text:
                    emit(f"{label}: {text[:180]}")

        auto_runs = session.metadata.get("autonomous_runs") if isinstance(session.metadata, dict) else None
        if isinstance(auto_runs, list) and auto_runs:
            last = auto_runs[-1]
            if isinstance(last, dict):
                target = str(last.get("target", "") or "-")
                mode_req = str(last.get("mode_requested", "") or "-")
                mode_eff = str(last.get("mode_effective", "") or mode_req)
                findings_added = int(last.get("findings_added", 0) or 0)
                emit(
                    f"Autonomous(last): target={target} mode={mode_req}->{mode_eff} "
                    f"added={findings_added}"
                )
        return ReplMetaResult(handled=True)

    if cmd_lower.startswith("spawn "):
        parts = line.split()
        role = parts[1] if len(parts) > 1 else "specialist"
        spawn_target = session.target
        if "on" in parts:
            idx = parts.index("on")
            if idx + 1 < len(parts):
                spawn_target = parts[idx + 1]
        agent_id = await controller.spawn_agent(role, spawn_target)
        emit(f"Agent spawned: {agent_id}")
        return ReplMetaResult(handled=True)

    if cmd_lower in ("agents", "agent list"):
        for info in controller.list_agents():
            emit(f"  {info.id} ({info.role}) — {info.status}")
        return ReplMetaResult(handled=True)

    if cmd_lower.startswith("kill "):
        agent_id = line[5:].strip()
        if agent_id.lower() == "all":
            await controller.kill_all()
            emit("All agents killed.")
        else:
            await controller.kill_agent(agent_id)
            emit(f"Agent killed: {agent_id}")
        return ReplMetaResult(handled=True)

    return ReplMetaResult(handled=False)
