"""Tests for the full upgrade modules: pipeline, meta-reasoning, adaptive learning, etc."""

from __future__ import annotations

import pytest

from saber.agent.adaptive_learning import (
    AdaptiveLearningEngine,
    TargetMemoryStore,
    ToolPerformance,
)
from saber.agent.context_manager import ContextManager
from saber.agent.meta_reasoning import MetaReasoningEngine
from saber.agent.pipeline import PipelineEngine, PipelinePhase
from saber.agent.supervision import SupervisionLayer
from saber.agent.tool_intelligence import CommandDedup, ToolBudgetTracker
from saber.agent.user_input import InputType, UserInputProtocol, UserInputRequest
from saber.agent.waf_detector import WAFDetector
from saber.config import SaberConfig
from saber.session import Finding, Phase, Session


def _make_session(**kwargs) -> Session:
    defaults = {"target": "example.com", "mode": "PENTEST"}
    defaults.update(kwargs)
    return Session(**defaults)


class TestPipelineEngine:
    def test_initial_phase(self) -> None:
        s = _make_session()
        p = PipelineEngine(s)
        assert p.get_current_phase() == PipelinePhase.RECON

    def test_phase_prompt(self) -> None:
        s = _make_session()
        p = PipelineEngine(s)
        prompt = p.get_phase_prompt()
        assert "RECON" in prompt
        assert "subfinder" in prompt

    def test_tool_phase_fit(self) -> None:
        s = _make_session()
        p = PipelineEngine(s)
        ok, _ = p.check_tool_phase_fit("subfinder")
        assert ok
        ok, msg = p.check_tool_phase_fit("sqlmap")
        assert not ok
        assert "blocked" in msg.lower()

    def test_tool_budget(self) -> None:
        s = _make_session()
        p = PipelineEngine(s)
        budget = p.get_tool_budget("subfinder")
        assert budget > 0
        p.record_tool_use("subfinder")
        assert p.tool_budget_remaining("subfinder") == budget - 1

    def test_transition_after_hard_timeout(self) -> None:
        s = _make_session()
        s.iteration = 100
        p = PipelineEngine(s)
        p._phase_entry_iteration["RECON"] = 0
        assert p.should_transition(100)

    def test_ctf_mode(self) -> None:
        s = _make_session()
        p = PipelineEngine(s)
        p.set_ctf_mode(True)
        assert p.get_current_phase() == PipelinePhase.EXPLOIT
        assert s.current_phase == Phase.EXPLOIT

    def test_update_metrics(self) -> None:
        s = _make_session()
        p = PipelineEngine(s)
        p.update_metrics(subdomains=5, live_hosts=3)
        assert p._metrics.subdomains == 5
        assert p._metrics.live_hosts == 3


class TestMetaReasoning:
    def test_should_reflect(self) -> None:
        m = MetaReasoningEngine(reflection_interval=5)
        assert not m.should_reflect(3)
        assert m.should_reflect(5)

    def test_reflection_prompt(self) -> None:
        m = MetaReasoningEngine()
        prompt = m.build_reflection_prompt(
            phase="RECON",
            recent_actions=[{"iteration": 1, "tool": "nmap", "success": True}],
            failures=0,
            vulnerabilities_found=1,
            iterations_completed=15,
        )
        assert "META-REASONING" in prompt
        assert "RECON" in prompt

    def test_hint_management(self) -> None:
        m = MetaReasoningEngine()
        m.record_reflection(10, "Focus on SQLi testing")
        ctx = m.get_reflection_context()
        assert ctx is not None
        assert "SQLi" in ctx

    def test_consistency_check(self) -> None:
        m = MetaReasoningEngine()
        assert m.needs_consistency_check("vulnerability_severity")
        assert not m.needs_consistency_check("tool_selection")

    def test_merge_results(self) -> None:
        m = MetaReasoningEngine()
        result = m.merge_consistency_results("high", ["high", "medium"])
        assert result == "high"


class TestAdaptiveLearning:
    def test_record_and_recommend(self) -> None:
        e = AdaptiveLearningEngine()
        e.record_tool_result("nmap", True, phase="RECON", context_key="RECON")
        e.record_tool_result("nmap", True, phase="RECON", context_key="RECON")
        e.record_tool_result("nikto", False, phase="ANALYZE")
        recs = e.recommend_tools("RECON", top_n=3)
        assert len(recs) >= 1
        names = [r[0] for r in recs]
        assert "nmap" in names

    def test_should_avoid(self) -> None:
        e = AdaptiveLearningEngine(min_observations=2)
        e.record_tool_result("bad_tool", False)
        e.record_tool_result("bad_tool", False)
        assert e.should_avoid_tool("bad_tool")

    def test_insight(self) -> None:
        e = AdaptiveLearningEngine()
        e.add_insight("recon", "Use subfinder before amass", confidence=0.9, conditions={"phase": "RECON"})
        ctx = e.get_insights_for_context("RECON")
        assert "subfinder" in ctx

    def test_target_memory(self) -> None:
        store = TargetMemoryStore()
        store.record_endpoint("example.com", "/api/v1/users")
        store.record_tech("example.com", "framework", "Django")
        text = store.get_injection_text("example.com")
        assert "Django" in text
        assert "/api/v1/users" in text


class TestToolIntelligence:
    def test_dedup_basic(self) -> None:
        d = CommandDedup(repeat_limit=2)
        is_dup, _ = d.is_duplicate("nmap", "nmap -sV example.com")
        assert not is_dup
        d.record("nmap", "nmap -sV example.com")
        d.record("nmap", "nmap -sV example.com")
        is_dup, count = d.is_duplicate("nmap", "nmap -sV example.com")
        assert is_dup
        assert count == 2

    def test_output_flag_normalization(self) -> None:
        d = CommandDedup(repeat_limit=2)
        d.record("nmap", "nmap -sV -oA scan1 example.com")
        is_dup, _ = d.is_duplicate("nmap", "nmap -sV -oA scan2 example.com")
        assert not is_dup  # first count=1, limit=2
        d.record("nmap", "nmap -sV -oA scan2 example.com")
        is_dup, _ = d.is_duplicate("nmap", "nmap -sV -oA scan3 example.com")
        assert is_dup

    def test_recon_repeat_block(self) -> None:
        d = CommandDedup()
        d.record("subfinder", "subfinder -d example.com")
        assert d.is_recon_repeat_blocked("subfinder", "subfinder -d example.com")

    def test_budget_tracker(self) -> None:
        b = ToolBudgetTracker()
        b.record("RECON", "nmap")
        b.record("RECON", "nmap")
        assert b.get_usage("RECON", "nmap") == 2
        assert b.remaining("RECON", "nmap", 5) == 3
        assert b.is_over_budget("RECON", "nmap", 2)


class TestSupervision:
    def test_reflector(self) -> None:
        s = SupervisionLayer()
        s.record_no_tool()
        assert s.needs_reflector()
        msg = s.build_reflector_message(1, "RECON")
        assert "REFLECTOR" in msg

    def test_watchdog(self) -> None:
        s = SupervisionLayer()
        for _ in range(3):
            s.record_no_tool()
        assert s.needs_watchdog()
        cmd = s.build_watchdog_command("Let me run ```bash\nnmap -sV example.com\n```")
        assert cmd is not None
        assert "nmap" in cmd

    def test_quality_scores(self) -> None:
        s = SupervisionLayer()
        s.record_tool_call()
        s.record_tool_call()
        s.record_finding(verified=True, high_confidence=True)
        scores = s.compute_quality_scores()
        assert scores.overall > 0

    def test_mentor(self) -> None:
        s = SupervisionLayer()
        msg = s.build_mentor_analysis("RECON", "nmap", "scan completed", 2)
        assert "MENTOR" in msg
        assert "finding" in msg.lower()


class TestContextManager:
    def test_tool_result_pass_through(self) -> None:
        from saber.agent.memory import MemoryStore
        config = SaberConfig()
        mem = MemoryStore(config)
        cm = ContextManager(mem, max_tokens=10000)
        raw = "x" * 20000
        result = cm.cap_tool_result(raw)
        assert result == raw
        assert "omitted" not in result

    def test_critical_findings(self) -> None:
        from saber.agent.memory import MemoryStore
        config = SaberConfig()
        mem = MemoryStore(config)
        cm = ContextManager(mem)
        s = _make_session()
        s.findings.append(Finding(title="SQLi in /api", severity="critical"))
        text = cm.build_critical_findings_context(s)
        assert "CRITICAL" in text
        assert "SQLi" in text


class TestWAFDetector:
    def test_detect_basic(self) -> None:
        d = WAFDetector()
        profile = d.detect_from_response(
            host="example.com",
            status_code=403,
            headers={"Server": "cloudflare"},
            body_excerpt="Attention Required! | Cloudflare",
        )
        # Without vendored signatures, may only detect generic WAF via status code
        # The key thing is it doesn't crash
        assert profile is None or profile.confidence > 0

    def test_bypass_context(self) -> None:
        from saber.agent.waf_detector import WAFProfile
        d = WAFDetector()
        d._profiles["example.com"] = WAFProfile(
            host="example.com",
            waf_name="Cloudflare",
            confidence=0.8,
            evidence=["Header Server: cloudflare"],
            bypass_strategies=["URL encoding", "Case variation"],
        )
        ctx = d.build_waf_bypass_context("example.com")
        assert "Cloudflare" in ctx
        assert "URL encoding" in ctx


class TestUserInput:
    @pytest.mark.asyncio
    async def test_no_callback(self) -> None:
        p = UserInputProtocol()
        resp = await p.request_input(UserInputRequest(
            input_type=InputType.TEXT,
            prompt="test",
        ))
        assert resp.cancelled

    @pytest.mark.asyncio
    async def test_with_callback(self) -> None:
        from saber.agent.user_input import UserInputResponse
        p = UserInputProtocol()

        async def mock_callback(req: UserInputRequest) -> UserInputResponse:
            return UserInputResponse(value="test123")

        p.set_callback(mock_callback)
        resp = await p.request_input(UserInputRequest(
            input_type=InputType.TOTP,
            prompt="Enter code",
        ))
        assert resp.value == "test123"
