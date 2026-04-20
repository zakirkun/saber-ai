"""Known false-positive pattern database."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class FPPattern:
    pattern: str
    tool: str = ""
    description: str = ""
    confidence: float = 0.8
    action: str = "discard"


KNOWN_FP_PATTERNS: list[FPPattern] = [
    FPPattern(
        pattern="connection refused",
        description="Service not available, not a vulnerability",
        confidence=0.9,
        action="discard",
    ),
    FPPattern(
        pattern="connection timed out",
        description="Network timeout, likely not a real finding",
        confidence=0.85,
        action="retry",
    ),
    FPPattern(
        pattern="host seems down",
        tool="nmap",
        description="Host not responding, firewall or offline",
        confidence=0.9,
        action="retry_with_pn",
    ),
    FPPattern(
        pattern="access denied",
        description="Generic access denied, not necessarily a vulnerability",
        confidence=0.7,
        action="verify",
    ),
    FPPattern(
        pattern="403 forbidden",
        description="Web server access control, may be normal behavior",
        confidence=0.6,
        action="verify",
    ),
    FPPattern(
        pattern="waf detected",
        description="WAF blocking requests, need evasion techniques",
        confidence=0.8,
        action="apply_evasion",
    ),
    FPPattern(
        pattern="blocked by",
        description="Request blocked by security device",
        confidence=0.8,
        action="apply_evasion",
    ),
    FPPattern(
        pattern="rate limit",
        description="Rate limiting detected, slow down",
        confidence=0.9,
        action="add_delay",
    ),
    FPPattern(
        pattern="captcha",
        description="CAPTCHA challenge, cannot proceed automatically",
        confidence=0.95,
        action="skip",
    ),
    FPPattern(
        pattern="honeypot",
        description="Possible honeypot detected",
        confidence=0.85,
        action="discard",
    ),
    FPPattern(
        pattern="all tested parameters do not appear to be injectable",
        tool="sqlmap",
        description="SQLMap found no injection, likely clean",
        confidence=0.9,
        action="mark_clean",
    ),
    FPPattern(
        pattern="no vulnerability found",
        description="Tool reported no findings",
        confidence=0.95,
        action="mark_clean",
    ),
    FPPattern(
        pattern="false positive",
        description="Tool itself reports false positive",
        confidence=0.9,
        action="discard",
    ),
    FPPattern(
        pattern="informational",
        description="Low-severity informational finding",
        confidence=0.5,
        action="downgrade",
    ),
    FPPattern(
        pattern="ssl certificate",
        description="SSL certificate issues are often informational",
        confidence=0.4,
        action="verify",
    ),
    FPPattern(
        pattern="no prototype pollution detected",
        tool="ppmap",
        description="PPmap found no pollution, target likely clean",
        confidence=0.9,
        action="mark_clean",
    ),
]


def get_patterns_for_tool(tool: str) -> list[FPPattern]:
    return [p for p in KNOWN_FP_PATTERNS if not p.tool or p.tool == tool]
