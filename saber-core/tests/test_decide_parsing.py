"""Regression tests for LLM decide() response parsing (full text, not 20-char prefix)."""

from saber.ai.base import Action
from saber.ai.thinking import parse_decision_choice, select_action_from_decide_response


def _opts(n: int) -> list[Action]:
    return [
        Action(name=f"skill_{i}", description=f"desc {i}")
        for i in range(1, n + 1)
    ]


def test_parse_choice_json_in_long_response() -> None:
    text = (
        "Let me analyze each option carefully.\n"
        "Option 1 is weak. Option 2 is okay.\n"
        'Final answer: {"choice": 3}\n'
    )
    assert parse_decision_choice(text, 5) == 2


def test_parse_choice_digit_at_end_after_long_reasoning() -> None:
    text = (
        "Based on the phase and target, we should prioritize breadth first.\n"
        "Options 1 and 2 are narrower; option 4 balances coverage.\n"
        "Therefore I select option 4.\n"
        "4"
    )
    assert parse_decision_choice(text, 5) == 3


def test_parse_choice_last_valid_integer_in_range() -> None:
    text = (
        "Comparing 1 vs 2 vs 3, the best fit for RECON is the third playbook.\n"
        "3"
    )
    assert parse_decision_choice(text, 5) == 2


def test_select_action_prefers_name_match_when_no_digit() -> None:
    options = [
        Action(name="alpha_recon", description="a"),
        Action(name="wayback_mining", description="b"),
    ]
    text = "The target needs historical URL discovery — use wayback_mining."
    picked = select_action_from_decide_response(options, text)
    assert picked.name == "wayback_mining"


def test_select_action_fallback_first() -> None:
    options = [Action(name="only", description="x")]
    assert select_action_from_decide_response(options, "gibberish no numbers").name == "only"
