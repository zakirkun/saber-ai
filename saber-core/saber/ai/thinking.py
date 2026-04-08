"""Extended thinking parser — extracts <think> blocks from various providers."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class ThinkingBlock:
    thinking: str
    output: str


_THINK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL)


def parse_thinking_blocks(text: str) -> ThinkingBlock:
    """Extract thinking content from <think>...</think> blocks.

    Works for Ollama/Qwen3, DeepSeek, and any model that emits <think> tags.
    Claude extended thinking is handled via the native API instead.
    """
    matches = _THINK_RE.findall(text)
    thinking = "\n\n".join(m.strip() for m in matches)
    output = _THINK_RE.sub("", text).strip()
    return ThinkingBlock(thinking=thinking, output=output)


def format_thinking_prompt(prompt: str, context: dict | None = None) -> str:
    """Wrap a prompt to encourage chain-of-thought reasoning."""
    ctx_block = ""
    if context:
        ctx_lines = [f"- {k}: {v}" for k, v in context.items() if v]
        if ctx_lines:
            ctx_block = "## Context\n" + "\n".join(ctx_lines) + "\n\n"

    return (
        f"{ctx_block}"
        f"## Objective\n{prompt}\n\n"
        "Think step-by-step. Consider edge cases, potential failures, "
        "and the best approach before producing your answer."
    )


def format_plan_prompt(objective: str, context: dict | None = None) -> str:
    """Build a structured planning prompt."""
    ctx_block = ""
    if context:
        ctx_lines = [f"- {k}: {v}" for k, v in context.items() if v]
        if ctx_lines:
            ctx_block = "Current context:\n" + "\n".join(ctx_lines) + "\n\n"

    return (
        f"{ctx_block}"
        f"Objective: {objective}\n\n"
        "Create a detailed, ordered execution plan. For each step specify:\n"
        "1. phase (RECON/ANALYZE/EXPLOIT/POST_EXPLOIT/CLEANUP/REPORT)\n"
        "2. skill or tool to use\n"
        "3. specific arguments/parameters\n"
        "4. expected output\n"
        "5. success criteria\n\n"
        "Return the plan as a JSON array of step objects."
    )


def format_decide_prompt(options: list[dict], context: dict | None = None) -> str:
    """Build a decision prompt from a list of action options."""
    ctx_block = ""
    if context:
        ctx_lines = [f"- {k}: {v}" for k, v in context.items() if v]
        if ctx_lines:
            ctx_block = "Context:\n" + "\n".join(ctx_lines) + "\n\n"

    options_text = "\n".join(
        f"{i+1}. {opt.get('name', 'unnamed')}: {opt.get('description', '')}"
        for i, opt in enumerate(options)
    )

    return (
        f"{ctx_block}"
        f"Choose the best action from these options:\n{options_text}\n\n"
        "Reason about each option, then return the number of the best choice "
        "and a brief justification."
    )
