"""PipelineEngine — phase-aware orchestration with budgets, transitions, and hints."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import structlog

from saber.session import Phase, Session

logger = structlog.get_logger()


class PipelinePhase(str, Enum):
    RECON = "RECON"
    ANALYZE = "ANALYZE"
    EXPLOIT = "EXPLOIT"
    REPORT = "REPORT"
    COMPLETE = "COMPLETE"


@dataclass
class PhaseConfig:
    phase: PipelinePhase
    max_iterations: int = 60
    soft_timeout: int = 30
    objective: str = ""
    recommended_tools: list[str] = field(default_factory=list)
    blocked_tools: list[str] = field(default_factory=list)
    transition_criteria: dict[str, int] = field(default_factory=dict)
    exploration_hints: list[str] = field(default_factory=list)
    confidence_threshold: float = 0.6


RECON_HINTS = [
    "Certificate transparency: use crt.sh JSON API for subdomain discovery",
    "DMARC/SPF/DKIM records can leak internal mail servers and infrastructure",
    "Wayback Machine URLs often reveal old endpoints, parameters, and JS files",
    "Check for common backup files: .bak, .old, .swp, ~, .DS_Store",
    "DNS zone transfer (AXFR) can expose full subdomain list if misconfigured",
    "GitHub/GitLab dorking for target repos may reveal API keys and endpoints",
    "robots.txt and sitemap.xml often reveal hidden paths",
    "Try ASN lookup to find all IP ranges owned by the target",
    "Check for subdomain takeover on CNAME records pointing to dead services",
    "HTTP headers (Server, X-Powered-By) reveal technology stack",
    "Check for open .git/.svn/.env/.htaccess at the web root",
    "Use multiple tools for subdomain enum: subfinder + amass + crt.sh for coverage",
]

ANALYSIS_HINTS = [
    "Enumerate parameters on discovered endpoints — hidden params are common vulns",
    "Check for CORS misconfiguration on all API endpoints",
    "Test for IDOR by manipulating numeric IDs and UUIDs in API calls",
    "Look for mass assignment by sending extra fields in POST/PUT requests",
    "Check JWT tokens: weak signing, none algorithm, expired token acceptance",
    "Test for SSRF on any URL input fields or webhook configurations",
    "Check for open redirect on login/callback/redirect parameters",
    "Analyze JavaScript files for API endpoints, secrets, and internal paths",
    "Test for rate limiting absence on login, registration, and password reset",
    "Check for verbose error messages revealing stack traces or DB info",
]

EXPLOIT_HINTS = [
    "Always verify findings with proof-of-concept before reporting",
    "Chain vulnerabilities: SSRF + cloud metadata = RCE potential",
    "For SQLi: extract version, current user, databases before going deeper",
    "For XSS: demonstrate cookie theft or session hijacking, not just alert(1)",
    "For IDOR: prove access to another user's data, not just a different response",
    "Test privilege escalation: horizontal (user→user) and vertical (user→admin)",
    "Check if WAF can be bypassed with encoding, case variation, or chunked transfer",
    "For file upload: test extension bypass, content-type bypass, magic bytes",
]

REPORT_HINTS = [
    "Include exact reproduction steps for every finding",
    "Provide impact assessment: what data/access is at risk",
    "Suggest specific remediation for each vulnerability",
    "Group findings by severity: CRITICAL > HIGH > MEDIUM > LOW",
]

DEFAULT_PHASE_CONFIGS: dict[PipelinePhase, PhaseConfig] = {
    PipelinePhase.RECON: PhaseConfig(
        phase=PipelinePhase.RECON,
        max_iterations=60,
        soft_timeout=30,
        objective="Discover attack surface: subdomains, live hosts, open ports, technologies, URLs",
        recommended_tools=["subfinder", "amass", "httpx", "nmap", "naabu", "katana", "waybackurls", "gau", "whatweb"],
        blocked_tools=["sqlmap", "ghauri", "commix", "hydra", "ppmap"],
        transition_criteria={"subdomains": 1, "live_hosts": 1, "urls": 3},
        exploration_hints=RECON_HINTS,
        confidence_threshold=0.55,
    ),
    PipelinePhase.ANALYZE: PhaseConfig(
        phase=PipelinePhase.ANALYZE,
        max_iterations=80,
        soft_timeout=40,
        objective="Identify vulnerabilities, misconfigurations, and injection points",
        recommended_tools=["nuclei", "nikto", "ffuf", "feroxbuster", "arjun", "testssl", "wpscan", "dalfox"],
        blocked_tools=["hydra"],
        transition_criteria={"vulnerabilities": 1},
        exploration_hints=ANALYSIS_HINTS,
        confidence_threshold=0.60,
    ),
    PipelinePhase.EXPLOIT: PhaseConfig(
        phase=PipelinePhase.EXPLOIT,
        max_iterations=100,
        soft_timeout=50,
        objective="Exploit confirmed vulnerabilities with proof-of-concept",
        recommended_tools=["sqlmap", "ghauri", "dalfox", "commix", "jwt_tool", "curl", "ppmap"],
        blocked_tools=[],
        transition_criteria={"verified_exploits": 1},
        exploration_hints=EXPLOIT_HINTS,
        confidence_threshold=0.65,
    ),
    PipelinePhase.REPORT: PhaseConfig(
        phase=PipelinePhase.REPORT,
        max_iterations=20,
        soft_timeout=15,
        objective="Generate comprehensive report with findings, evidence, and remediation",
        recommended_tools=[],
        blocked_tools=[],
        transition_criteria={},
        exploration_hints=REPORT_HINTS,
        confidence_threshold=0.80,
    ),
}

TOOL_BUDGETS: dict[PipelinePhase, dict[str, int]] = {
    PipelinePhase.RECON: {
        "subfinder": 3, "amass": 2, "nmap": 5, "httpx": 5, "naabu": 3,
        "katana": 3, "waybackurls": 2, "gau": 2, "whatweb": 5, "masscan": 2,
        "dnsx": 3, "ffuf": 2, "gobuster": 2, "dirsearch": 2,
    },
    PipelinePhase.ANALYZE: {
        "nuclei": 5, "nikto": 3, "ffuf": 8, "feroxbuster": 5,
        "arjun": 5, "testssl": 2, "sslscan": 2, "wpscan": 2,
        "dalfox": 3, "semgrep": 2, "gitleaks": 2,
    },
    PipelinePhase.EXPLOIT: {
        "sqlmap": 10, "ghauri": 5, "dalfox": 8, "commix": 5, "ppmap": 8,
        "hydra": 3, "jwt_tool": 5, "curl": 50,
    },
    PipelinePhase.REPORT: {},
}


@dataclass
class PhaseMetrics:
    """Tracks metrics for phase transition decisions."""
    subdomains: int = 0
    live_hosts: int = 0
    urls: int = 0
    open_ports: int = 0
    vulnerabilities: int = 0
    verified_exploits: int = 0
    technologies: int = 0


class PipelineEngine:
    """Manages phase transitions, tool budgets, and exploration guidance."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self._configs = dict(DEFAULT_PHASE_CONFIGS)
        self._phase_entry_iteration: dict[str, int] = {}
        self._tool_usage: dict[str, dict[str, int]] = {}
        self._ctf_mode = False
        self._metrics = PhaseMetrics()
        self._phase_start_time: dict[str, float] = {}
        self._stagnation_counter = 0
        self._last_metrics_snapshot = PhaseMetrics()

        current = self._to_pipeline_phase(session.current_phase)
        self._phase_entry_iteration[current.value] = session.iteration
        self._phase_start_time[current.value] = time.monotonic()

    @staticmethod
    def _to_pipeline_phase(session_phase: Phase) -> PipelinePhase:
        mapping = {
            Phase.RECON: PipelinePhase.RECON,
            Phase.ANALYZE: PipelinePhase.ANALYZE,
            Phase.EXPLOIT: PipelinePhase.EXPLOIT,
            Phase.REPORT: PipelinePhase.REPORT,
        }
        return mapping.get(session_phase, PipelinePhase.RECON)

    @staticmethod
    def _to_session_phase(pp: PipelinePhase) -> Phase:
        mapping = {
            PipelinePhase.RECON: Phase.RECON,
            PipelinePhase.ANALYZE: Phase.ANALYZE,
            PipelinePhase.EXPLOIT: Phase.EXPLOIT,
            PipelinePhase.REPORT: Phase.REPORT,
        }
        return mapping.get(pp, Phase.RECON)

    def get_current_phase(self) -> PipelinePhase:
        return self._to_pipeline_phase(self._session.current_phase)

    def get_phase_config(self) -> PhaseConfig:
        return self._configs.get(self.get_current_phase(), self._configs[PipelinePhase.RECON])

    def set_ctf_mode(self, enabled: bool = True) -> None:
        self._ctf_mode = enabled
        if enabled:
            self._session.current_phase = Phase.EXPLOIT
            self._phase_entry_iteration[PipelinePhase.EXPLOIT.value] = self._session.iteration
            logger.info("ctf_mode_enabled", skipped_to="EXPLOIT")

    def update_metrics(
        self,
        subdomains: int = 0,
        live_hosts: int = 0,
        urls: int = 0,
        open_ports: int = 0,
        vulnerabilities: int = 0,
        verified_exploits: int = 0,
        technologies: int = 0,
    ) -> None:
        self._metrics.subdomains += subdomains
        self._metrics.live_hosts += live_hosts
        self._metrics.urls += urls
        self._metrics.open_ports += open_ports
        self._metrics.vulnerabilities += vulnerabilities
        self._metrics.verified_exploits += verified_exploits
        self._metrics.technologies += technologies

    def should_transition(self, current_iteration: int) -> bool:
        phase = self.get_current_phase()
        if phase == PipelinePhase.COMPLETE:
            return False
        cfg = self.get_phase_config()

        entry_iter = self._phase_entry_iteration.get(phase.value, 0)
        phase_iterations = current_iteration - entry_iter

        if phase_iterations >= cfg.max_iterations:
            logger.info("phase_hard_timeout", phase=phase.value, iterations=phase_iterations)
            return True

        if phase_iterations >= cfg.soft_timeout:
            if self._is_stagnant():
                logger.info("phase_soft_timeout_stagnant", phase=phase.value)
                return True

        confidence = self._transition_confidence(phase)
        if confidence >= cfg.confidence_threshold:
            logger.info("phase_confidence_met", phase=phase.value, confidence=confidence)
            return True

        return False

    def _transition_confidence(self, phase: PipelinePhase) -> float:
        cfg = self._configs.get(phase)
        if not cfg or not cfg.transition_criteria:
            return 0.0

        met = 0
        total = len(cfg.transition_criteria)
        for key, required in cfg.transition_criteria.items():
            actual = getattr(self._metrics, key, 0)
            if actual >= required:
                met += 1

        base = met / max(total, 1)

        entry = self._phase_entry_iteration.get(phase.value, 0)
        elapsed = self._session.iteration - entry
        maturity_bonus = min(0.15, elapsed * 0.005)

        return min(1.0, base * 0.85 + maturity_bonus)

    def _is_stagnant(self) -> bool:
        snapshot = self._last_metrics_snapshot
        current = self._metrics
        changed = (
            current.subdomains != snapshot.subdomains
            or current.live_hosts != snapshot.live_hosts
            or current.urls != snapshot.urls
            or current.vulnerabilities != snapshot.vulnerabilities
            or current.verified_exploits != snapshot.verified_exploits
        )
        if changed:
            self._stagnation_counter = 0
            self._last_metrics_snapshot = PhaseMetrics(
                subdomains=current.subdomains,
                live_hosts=current.live_hosts,
                urls=current.urls,
                open_ports=current.open_ports,
                vulnerabilities=current.vulnerabilities,
                verified_exploits=current.verified_exploits,
                technologies=current.technologies,
            )
            return False

        self._stagnation_counter += 1
        return self._stagnation_counter >= 5

    def transition(self) -> PipelinePhase:
        phase = self.get_current_phase()
        order = [PipelinePhase.RECON, PipelinePhase.ANALYZE, PipelinePhase.EXPLOIT, PipelinePhase.REPORT, PipelinePhase.COMPLETE]
        try:
            idx = order.index(phase)
        except ValueError:
            return phase

        if idx >= len(order) - 1:
            return phase

        new_phase = order[idx + 1]
        self._session.current_phase = self._to_session_phase(new_phase)
        self._phase_entry_iteration[new_phase.value] = self._session.iteration
        self._phase_start_time[new_phase.value] = time.monotonic()
        self._stagnation_counter = 0

        logger.info("phase_transition", from_phase=phase.value, to_phase=new_phase.value)
        return new_phase

    def check_tool_phase_fit(self, tool_name: str) -> tuple[bool, str]:
        cfg = self.get_phase_config()
        if tool_name in cfg.blocked_tools:
            return False, f"Tool '{tool_name}' is blocked in {cfg.phase.value} phase"
        if cfg.recommended_tools and tool_name not in cfg.recommended_tools:
            return True, f"Tool '{tool_name}' is not recommended for {cfg.phase.value} (allowed but not ideal)"
        return True, ""

    def get_tool_budget(self, tool_name: str) -> int:
        phase = self.get_current_phase()
        budgets = TOOL_BUDGETS.get(phase, {})
        return budgets.get(tool_name, 20)

    def record_tool_use(self, tool_name: str) -> int:
        phase = self.get_current_phase().value
        if phase not in self._tool_usage:
            self._tool_usage[phase] = {}
        self._tool_usage[phase][tool_name] = self._tool_usage[phase].get(tool_name, 0) + 1
        return self._tool_usage[phase][tool_name]

    def tool_budget_remaining(self, tool_name: str) -> int:
        phase = self.get_current_phase().value
        used = self._tool_usage.get(phase, {}).get(tool_name, 0)
        budget = self.get_tool_budget(tool_name)
        return max(0, budget - used)

    def get_phase_prompt(self) -> str:
        cfg = self.get_phase_config()
        phase = self.get_current_phase()
        entry = self._phase_entry_iteration.get(phase.value, 0)
        elapsed = self._session.iteration - entry

        lines = [
            f"## Current Phase: {phase.value}",
            f"Objective: {cfg.objective}",
            f"Phase iteration: {elapsed}/{cfg.max_iterations} (soft timeout: {cfg.soft_timeout})",
            "",
        ]

        if cfg.recommended_tools:
            lines.append(f"Recommended tools: {', '.join(cfg.recommended_tools)}")
        if cfg.blocked_tools:
            lines.append(f"Blocked tools (do NOT use): {', '.join(cfg.blocked_tools)}")
        lines.append("")

        m = self._metrics
        lines.append("### Progress Metrics")
        lines.append(f"- Subdomains: {m.subdomains}")
        lines.append(f"- Live hosts: {m.live_hosts}")
        lines.append(f"- URLs: {m.urls}")
        lines.append(f"- Open ports: {m.open_ports}")
        lines.append(f"- Vulnerabilities: {m.vulnerabilities}")
        lines.append(f"- Verified exploits: {m.verified_exploits}")
        lines.append("")

        if cfg.exploration_hints:
            lines.append("### Exploration Hints")
            for i, hint in enumerate(cfg.exploration_hints[:6], 1):
                lines.append(f"{i}. {hint}")

        return "\n".join(lines)

    def get_transition_prompt(self, new_phase: PipelinePhase) -> str:
        cfg = self._configs.get(new_phase)
        if not cfg:
            return f"Transitioning to {new_phase.value}."
        return (
            f"## Phase Transition: {new_phase.value}\n"
            f"New objective: {cfg.objective}\n"
            f"Recommended tools: {', '.join(cfg.recommended_tools[:8])}\n"
            f"Focus on the new phase objectives. Previous phase data is available in context."
        )
