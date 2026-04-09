"""Extended thinking parser — extracts <think> blocks from various providers."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from saber.ai.base import Action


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

    n = len(options)
    options_text = "\n".join(
        f"{i+1}. {opt.get('name', 'unnamed')}: {opt.get('description', '')}"
        for i, opt in enumerate(options)
    )

    return (
        f"{ctx_block}"
        f"Choose the best action from these options:\n{options_text}\n\n"
        "You may reason step-by-step first. "
        f"End with your final answer in ONE of these forms:\n"
        f"- A single line with only the number 1–{n} (the chosen option), or\n"
        f'- A JSON object: {{"choice": <number>}} where <number> is 1–{n}.\n'
    )


_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)


def _iter_json_snippets(text: str) -> list[str]:
    """Collect JSON-looking substrings to try parsing."""
    out: list[str] = []
    t = text.strip()
    if not t:
        return out
    out.append(t)
    for m in _JSON_FENCE_RE.finditer(t):
        block = m.group(1).strip()
        if block:
            out.append(block)
    # Trailing {...} without fence
    lb, rb = t.rfind("{"), t.rfind("}")
    if lb != -1 and rb != -1 and rb > lb:
        out.append(t[lb : rb + 1])
    return out


def parse_decision_choice(content: str, num_options: int) -> int | None:
    """Parse 0-based option index from a model response (full text, not a prefix).

    Tries JSON ``{"choice": N}``, explicit phrases, last-line integer, then the last
    valid standalone integer in range ``1..num_options`` (models often conclude with it).
    """
    if num_options < 1:
        return None
    text = (content or "").strip()
    if not text:
        return None

    for snippet in _iter_json_snippets(text):
        try:
            obj = json.loads(snippet)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(obj, dict):
            c = obj.get("choice")
            if c is not None:
                try:
                    n = int(c)
                    if 1 <= n <= num_options:
                        return n - 1
                except (ValueError, TypeError):
                    pass

    # Inline JSON fragment: "choice": 3
    for m in re.finditer(r'["\']choice["\']\s*:\s*(\d+)', text):
        try:
            n = int(m.group(1))
            if 1 <= n <= num_options:
                return n - 1
        except ValueError:
            pass

    # Phrases: "option 3", "choice #2"
    phrase_re = re.compile(
        r"(?i)(?:option|choice|select|pick|answer)\s*(?:#|:|is|=)?\s*(\d+)"
    )
    for m in reversed(list(phrase_re.finditer(text))):
        try:
            n = int(m.group(1))
            if 1 <= n <= num_options:
                return n - 1
        except ValueError:
            pass

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if lines:
        last = lines[-1]
        if last.isdigit():
            n = int(last)
            if 1 <= n <= num_options:
                return n - 1

    last_int: int | None = None
    for m in re.finditer(r"\b(\d+)\b", text):
        try:
            n = int(m.group(1))
            if 1 <= n <= num_options:
                last_int = n
        except ValueError:
            pass
    if last_int is not None:
        return last_int - 1

    return None


def _match_option_name_last(options: list[Action], text: str) -> int | None:
    """If the response names a skill/action, return the last matching option index."""
    best_i: int | None = None
    best_pos = -1
    for i, opt in enumerate(options):
        name = (opt.name or "").strip()
        if len(name) < 2:
            continue
        m = re.search(rf"\b{re.escape(name)}\b", text, re.IGNORECASE)
        if m and m.start() >= best_pos:
            best_pos = m.start()
            best_i = i
    return best_i


def select_action_from_decide_response(options: list[Action], content: str) -> Action:
    """Map model text to an ``Action`` from ``options`` (used by all providers' ``decide``)."""
    if not options:
        return Action(name="noop")
    idx = parse_decision_choice(content, len(options))
    if idx is not None:
        return options[idx]
    name_idx = _match_option_name_last(options, content)
    if name_idx is not None:
        return options[name_idx]
    return options[0]
