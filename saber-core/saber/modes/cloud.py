"""CLOUD mode — AWS, GCP, Azure infrastructure security."""

from saber.modes.registry import ALL_PHASES, ModeConfig

CLOUD_MODE = ModeConfig(
    name="CLOUD",
    description="Cloud infrastructure security — AWS, GCP, Azure",
    phases=ALL_PHASES,
    aggressiveness=3,
    scope_strict=True,
    cloud_tools=True,
    tools_priority=["cloudsplaining", "prowler", "pacu", "scout-suite"],
    report_format="CLOUD_SECURITY",
)
