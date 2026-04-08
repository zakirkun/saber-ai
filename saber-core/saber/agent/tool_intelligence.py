"""ToolIntelligence — command dedup, recon repeat blocking, and tool budget tracking."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import structlog

logger = structlog.get_logger()

_OUTPUT_FLAG_RE = re.compile(r"(\s+-(oA|oN|oX|oG|oJ|o)\s+[^\s]+)")
_OUTPUT_LONG_RE = re.compile(r"(\s+--output\s*=?\s*[^\s]+)")
_REDIRECT_RE = re.compile(r"(\s*>\s*[^\s]+(\s+2>&1)?)")
_COOKIE_RE = re.compile(r"(\s+-[bc]\s+output/cookies\.txt)")
_COOKIE_JAR_RE = re.compile(r"(\s+--cookie(?:-jar)?\s+[^\s]+)")
_TIMESTAMP_RE = re.compile(r"_[0-9]{8}_[0-9]{6}\.")

RECON_BINARIES = frozenset({
    "subfinder", "amass", "assetfinder", "findomain", "shuffledns",
    "massdns", "dnsx", "sublist3r", "nmap", "masscan", "naabu",
    "rustscan", "httpx", "httprobe", "whatweb", "katana",
    "waybackurls", "gau", "gospider", "hakrawler",
})


class CommandDedup:
    """Prevent duplicate tool executions by normalizing and hashing commands."""

    def __init__(self, repeat_limit: int = 2) -> None:
        self._counts: dict[str, int] = {}
        self._phase_counts: dict[str, dict[str, int]] = {}
        self.repeat_limit = repeat_limit

    def _normalize(self, tool_name: str, command: str) -> str:
        cmd = command
        cmd = _OUTPUT_FLAG_RE.sub("", cmd)
        cmd = _OUTPUT_LONG_RE.sub("", cmd)
        cmd = _REDIRECT_RE.sub("", cmd)
        cmd = _COOKIE_RE.sub("", cmd)
        cmd = _COOKIE_JAR_RE.sub("", cmd)
        cmd = _TIMESTAMP_RE.sub(".", cmd)
        return f"{tool_name}:{cmd.strip()}"

    def _hash(self, normalized: str) -> str:
        return hashlib.md5(normalized.encode()).hexdigest()

    def is_duplicate(self, tool_name: str, command: str, phase: str = "") -> tuple[bool, int]:
        """Check if this command is a duplicate. Returns (is_dup, count)."""
        normalized = self._normalize(tool_name, command)
        key = self._hash(normalized)

        count = self._counts.get(key, 0)
        if count >= self.repeat_limit:
            logger.info("command_dedup_blocked", tool=tool_name, count=count, limit=self.repeat_limit)
            return True, count
        return False, count

    def record(self, tool_name: str, command: str, phase: str = "") -> int:
        normalized = self._normalize(tool_name, command)
        key = self._hash(normalized)

        self._counts[key] = self._counts.get(key, 0) + 1

        if phase:
            if phase not in self._phase_counts:
                self._phase_counts[phase] = {}
            self._phase_counts[phase][key] = self._phase_counts[phase].get(key, 0) + 1

        return self._counts[key]

    def is_recon_repeat_blocked(self, tool_name: str, command: str) -> bool:
        """Block re-execution of recon binaries that already ran successfully."""
        binary = command.strip().split()[0] if command.strip() else tool_name
        binary = binary.split("/")[-1]
        if binary not in RECON_BINARIES:
            return False

        normalized = self._normalize(tool_name, command)
        key = self._hash(normalized)
        count = self._counts.get(key, 0)
        if count >= 1:
            logger.info("recon_repeat_blocked", binary=binary, count=count)
            return True
        return False


class ToolBudgetTracker:
    """Track tool usage per phase against configured budgets."""

    def __init__(self) -> None:
        self._usage: dict[str, dict[str, int]] = {}

    def record(self, phase: str, tool_name: str) -> int:
        if phase not in self._usage:
            self._usage[phase] = {}
        self._usage[phase][tool_name] = self._usage[phase].get(tool_name, 0) + 1
        return self._usage[phase][tool_name]

    def get_usage(self, phase: str, tool_name: str) -> int:
        return self._usage.get(phase, {}).get(tool_name, 0)

    def remaining(self, phase: str, tool_name: str, budget: int) -> int:
        used = self.get_usage(phase, tool_name)
        return max(0, budget - used)

    def is_over_budget(self, phase: str, tool_name: str, budget: int) -> bool:
        return self.get_usage(phase, tool_name) >= budget

    def get_phase_summary(self, phase: str) -> dict[str, int]:
        return dict(self._usage.get(phase, {}))
