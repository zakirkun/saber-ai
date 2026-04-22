from __future__ import annotations

from saber.agent.agent_v2 import AutonomousRunner, RunConfig
from saber.agent.models_v2 import AutonomousPhase, Finding, SharedContext


def _ctx_one() -> SharedContext:
    ctx = SharedContext(target="example.com")
    ctx.add_endpoint("https://a.example.com")
    ctx.mark_phase(AutonomousPhase.RECON)
    ctx.mark_phase(AutonomousPhase.ENUM)
    ctx.phase_stats[AutonomousPhase.RECON].queued = 2
    ctx.phase_stats[AutonomousPhase.ENUM].executed = 3
    ctx.add_finding(
        Finding(
            id="F-0001",
            title="XSS",
            description="Reflected XSS",
            severity="high",
            tool="nuclei",
            target="https://a.example.com",
        ),
        phase=AutonomousPhase.ANALYZE,
    )
    return ctx


def _ctx_two() -> SharedContext:
    ctx = SharedContext(target="example.com")
    ctx.add_endpoint("https://b.example.com")
    ctx.mark_phase(AutonomousPhase.ANALYZE)
    ctx.mark_phase(AutonomousPhase.EXPLOIT)
    ctx.phase_stats[AutonomousPhase.ANALYZE].executed = 4
    ctx.phase_stats[AutonomousPhase.EXPLOIT].executed = 1
    ctx.add_finding(
        Finding(
            id="F-0100",
            title="XSS",
            description="Duplicate by title/target/severity/tool",
            severity="high",
            tool="nuclei",
            target="https://a.example.com",
        ),
        phase=AutonomousPhase.ANALYZE,
    )
    ctx.add_finding(
        Finding(
            id="F-0101",
            title="Prototype Pollution",
            description="Prototype pollution in API",
            severity="critical",
            tool="ppmap",
            target="https://b.example.com/api?id=1",
        ),
        phase=AutonomousPhase.EXPLOIT,
    )
    return ctx


def test_merge_contexts_for_parallel_agents() -> None:
    runner = AutonomousRunner(RunConfig(target="example.com", parallel_agents=2))
    merged = runner._merge_contexts([_ctx_one(), _ctx_two()])

    assert "https://a.example.com" in merged.endpoints
    assert "https://b.example.com" in merged.endpoints
    assert len(merged.findings) == 2
    assert merged.phase_stats[AutonomousPhase.RECON].queued == 2
    assert merged.phase_stats[AutonomousPhase.ANALYZE].executed == 4
    assert merged.phase_stats[AutonomousPhase.EXPLOIT].executed == 1
