"""SupervisionLayer — reflector, watchdog, mentor, and quality scoring."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import structlog

logger = structlog.get_logger()

_FAKE_CMD_BLOCK_RE = re.compile(r"```(?:bash|sh|shell)?\s*\n(.*?)```", re.DOTALL)
_BACKTICK_CMD_RE = re.compile(r"`([^`]+)`")

SAFE_COMMAND_PREFIXES = frozenset({
    "nmap", "masscan", "rustscan", "subfinder", "amass", "dnsx",
    "httpx", "nuclei", "nikto", "whatweb", "ffuf", "feroxbuster",
    "gobuster", "dirsearch", "katana", "naabu", "testssl", "sslscan",
    "wpscan", "dalfox", "arjun", "gitleaks", "trufflehog", "semgrep",
    "sqlmap", "ghauri", "commix", "hydra", "jwt_tool", "curl", "wget", "ppmap",
    "waybackurls", "gau", "shodan", "whois", "dig", "host", "nslookup",
    "traceroute", "ping", "cat", "ls", "grep", "head", "tail", "wc",
    "sort", "uniq", "jq", "python", "python3",
})

DANGEROUS_PATTERNS = [
    r"rm\s+-rf\s+/",
    r"mkfs\.",
    r"dd\s+if=",
    r":(){ :\|:& };:",
    r"chmod\s+-R\s+777\s+/",
    r"shutdown",
    r"reboot",
    r"init\s+0",
]


@dataclass
class QualityScores:
    evidence: float = 0.0
    reproducibility: float = 0.0
    impact: float = 0.0
    overall: float = 0.0
    weak_penalty: float = 0.0


@dataclass
class SupervisionState:
    no_tool_iterations: int = 0
    total_tool_calls: int = 0
    total_findings: int = 0
    verified_findings: int = 0
    evidence_artifacts: int = 0
    high_confidence_findings: int = 0
    reports_generated: int = 0


class SupervisionLayer:
    """Monitors agent behavior and provides corrective guidance.

    Components:
    - Reflector: Escalating messages when LLM responds without tool calls
    - Watchdog: Auto-extract and execute commands from text as last resort
    - Mentor: Post-execution guidance based on results
    - Quality scorer: Evidence/Reproducibility/Impact metrics
    """

    WATCHDOG_THRESHOLD = 3

    def __init__(self) -> None:
        self.state = SupervisionState()
        self._dangerous_re = [re.compile(p) for p in DANGEROUS_PATTERNS]

    def record_tool_call(self) -> None:
        self.state.total_tool_calls += 1
        self.state.no_tool_iterations = 0

    def record_no_tool(self) -> None:
        self.state.no_tool_iterations += 1

    def record_finding(self, verified: bool = False, high_confidence: bool = False) -> None:
        self.state.total_findings += 1
        if verified:
            self.state.verified_findings += 1
        if high_confidence:
            self.state.high_confidence_findings += 1

    def record_evidence_artifact(self) -> None:
        self.state.evidence_artifacts += 1

    def needs_reflector(self) -> bool:
        return self.state.no_tool_iterations >= 1

    def build_reflector_message(self, attempt: int, phase: str) -> str:
        if attempt == 1:
            issue = "You responded with analysis text but did not call any tool or execute any command."
            action = "Execute a tool NOW to continue the assessment. No more planning — act."
        elif attempt == 2:
            issue = f"REFLECTOR (attempt {attempt}): Text-only response received again."
            action = "You MUST execute a command or use a skill in your response — no more text-only planning."
        else:
            issue = f"REFLECTOR (attempt {attempt}): Still no tool execution after {attempt} attempts."
            action = (
                "FINAL WARNING: Execute a command immediately. "
                "Watchdog auto-execution activates next iteration."
            )
        return (
            f"[REFLECTOR phase={phase}]\n"
            f"Issue: {issue}\n"
            f"Action: {action}\n"
        )

    def needs_watchdog(self) -> bool:
        return self.state.no_tool_iterations >= self.WATCHDOG_THRESHOLD

    def build_watchdog_command(self, content: str, thinking: str = "") -> str | None:
        """Extract a safe shell command from LLM text output as last resort."""
        candidates: list[str] = []

        for block in _FAKE_CMD_BLOCK_RE.findall(content):
            for line in block.strip().splitlines():
                line = line.strip().lstrip("$ ")
                if line and not line.startswith("#"):
                    candidates.append(line)

        for raw_line in (content + "\n" + thinking).splitlines():
            line = raw_line.strip()
            bt_match = _BACKTICK_CMD_RE.search(line)
            if bt_match:
                candidates.append(bt_match.group(1).strip())

        for candidate in candidates:
            if len(candidate) > 5000:
                continue
            first_word = candidate.split()[0].split("/")[-1] if candidate.split() else ""
            if first_word not in SAFE_COMMAND_PREFIXES:
                continue
            if self._is_dangerous(candidate):
                continue
            logger.info("watchdog_extracted", command=candidate[:200])
            self.state.no_tool_iterations = 0
            return candidate

        return None

    def _is_dangerous(self, command: str) -> bool:
        for pat in self._dangerous_re:
            if pat.search(command):
                return True
        return False

    def build_mentor_analysis(
        self,
        phase: str,
        tool_name: str,
        output_excerpt: str,
        findings_added: int,
    ) -> str:
        lines = [f"[MENTOR phase={phase}]"]

        if findings_added > 0:
            lines.append(f"Good: {findings_added} finding(s) extracted from {tool_name}.")
            lines.append("Next: Verify each finding with a different tool or approach.")
        elif "error" in output_excerpt.lower() or "failed" in output_excerpt.lower():
            lines.append(f"Tool '{tool_name}' had errors. Consider:")
            lines.append("  - Different flags or parameters")
            lines.append("  - Alternative tool for the same purpose")
            lines.append("  - Check if the target is alive and in scope")
        else:
            lines.append(f"Tool '{tool_name}' completed. Analyze the output for:")
            lines.append("  - New endpoints, subdomains, or parameters")
            lines.append("  - Potential vulnerabilities to investigate further")
            lines.append("  - Technology indicators for targeted testing")

        return "\n".join(lines)

    def compute_quality_scores(self) -> QualityScores:
        s = self.state
        total = max(s.total_findings, 1)

        evidence = 0.0
        if s.evidence_artifacts > 0:
            evidence += min(0.4, s.evidence_artifacts * 0.16)
        if s.high_confidence_findings > 0:
            evidence += min(0.3, s.high_confidence_findings * 0.10)
        evidence = min(1.0, evidence)

        repro = 0.0
        if s.total_tool_calls > 0:
            repro += min(0.3, s.total_tool_calls * 0.03)
        if s.verified_findings > 0:
            repro += min(0.4, s.verified_findings * 0.10)
        if s.reports_generated > 0:
            repro += 0.26
        repro = min(1.0, repro)

        impact = 0.0
        if s.verified_findings > 0:
            impact += min(0.5, s.verified_findings * 0.22)
        if s.reports_generated > 0:
            impact += 0.18
        impact = min(1.0, impact)

        weak_ratio = max(0, s.total_findings - s.verified_findings) / total
        weak_penalty = min(0.20, weak_ratio * 0.04 * s.total_findings)

        overall = (evidence * 0.40 + repro * 0.35 + impact * 0.25) - weak_penalty

        return QualityScores(
            evidence=round(evidence, 3),
            reproducibility=round(repro, 3),
            impact=round(impact, 3),
            overall=round(max(0, overall), 3),
            weak_penalty=round(weak_penalty, 3),
        )

    def build_quality_scoreboard(self, phase: str) -> str:
        scores = self.compute_quality_scores()
        s = self.state
        return (
            f"[QUALITY SCOREBOARD phase={phase}]\n"
            f"  Evidence:        {scores.evidence:.1%}\n"
            f"  Reproducibility: {scores.reproducibility:.1%}\n"
            f"  Impact:          {scores.impact:.1%}\n"
            f"  Overall:         {scores.overall:.1%} (penalty: -{scores.weak_penalty:.1%})\n"
            f"  Stats: {s.total_findings} findings, {s.verified_findings} verified, "
            f"{s.total_tool_calls} tool calls, {s.evidence_artifacts} artifacts"
        )
