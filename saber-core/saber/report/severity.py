"""CVSS scoring and severity utilities."""

from __future__ import annotations

from dataclasses import dataclass


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class CVSSScore:
    score: float
    severity: str
    vector: str = ""

    @staticmethod
    def from_score(score: float) -> CVSSScore:
        if score >= 9.0:
            sev = "critical"
        elif score >= 7.0:
            sev = "high"
        elif score >= 4.0:
            sev = "medium"
        elif score >= 0.1:
            sev = "low"
        else:
            sev = "info"
        return CVSSScore(score=score, severity=sev)


def severity_sort_key(severity: str) -> int:
    return SEVERITY_ORDER.get(severity.lower(), 5)


def group_by_severity(findings: list[dict]) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = {
        "critical": [],
        "high": [],
        "medium": [],
        "low": [],
        "info": [],
    }
    for f in findings:
        sev = f.get("severity", "info").lower()
        if sev not in groups:
            sev = "info"
        groups[sev].append(f)
    return groups


def severity_stats(findings: list[dict]) -> dict[str, int]:
    grouped = group_by_severity(findings)
    return {k: len(v) for k, v in grouped.items()}
