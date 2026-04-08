"""BLUE TEAM mode — defensive analysis, log review, threat hunting."""

from saber.modes.registry import ModeConfig

BLUE_TEAM_MODE = ModeConfig(
    name="BLUE_TEAM",
    description="Defensive analysis, log review, threat hunting",
    phases=["ANALYZE", "REPORT"],
    aggressiveness=1,
    scope_strict=True,
    offensive_tools_disabled=True,
    report_format="SOC_REPORT",
    default_checklist="blue_team_review",
)
