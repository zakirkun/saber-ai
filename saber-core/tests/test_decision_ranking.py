"""Tests for skill ranking, step-query bonus, and diversify top-N."""

from saber.agent.decision import _rank_skills_for_autonomous
from saber.agent.tool_alternatives import diversify_ranked_skills
from saber.skills.loader import SkillDefinition


def _skill(
    name: str,
    *,
    tools: list[str] | None = None,
    tags: list[str] | None = None,
    keywords: list[str] | None = None,
) -> SkillDefinition:
    return SkillDefinition(
        name=name,
        phase=["RECON"],
        modes=["PENTEST"],
        tools=tools or [],
        tags=tags or ["recon"],
        keywords=keywords or [],
    )


def test_rank_deprioritizes_recent_skill() -> None:
    a = _skill("alpha", tools=["nmap"])
    b = _skill("beta", tools=["httpx"])
    ranked = _rank_skills_for_autonomous(
        [a, b],
        recent_output="",
        recent_skill_names=["alpha"],
        recommended_tools=[],
        step_matched_skill_names=set(),
    )
    assert ranked[0].name == "beta"


def test_rank_step_match_bonus_orders_tie() -> None:
    a = _skill("a", tools=["curl"])
    b = _skill("b", tools=["curl"])
    ranked = _rank_skills_for_autonomous(
        [a, b],
        recent_output="",
        recent_skill_names=[],
        recommended_tools=[],
        step_matched_skill_names={"b"},
    )
    assert ranked[0].name == "b"


def test_diversify_mixed_buckets_then_fill() -> None:
    w = _skill("wb", tools=["waybackurls"])
    n = _skill("nm", tools=["nmap"])
    g = _skill("ga", tools=["gau"])
    ranked = [w, n, g]
    div = diversify_ranked_skills(ranked, "RECON", limit=3, max_per_category=1)
    assert len(div) == 3
    assert {s.name for s in div} == {"wb", "nm", "ga"}


def test_diversify_fills_limit_after_cap() -> None:
    skills = [
        _skill(f"s{i}", tools=["waybackurls"] if i < 5 else ["nmap"])
        for i in range(8)
    ]
    div = diversify_ranked_skills(skills, "RECON", limit=6, max_per_category=2)
    assert len(div) == 6
