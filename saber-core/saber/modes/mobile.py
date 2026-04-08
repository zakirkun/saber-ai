"""MOBILE mode — Android and iOS application security."""

from saber.modes.registry import ALL_PHASES, ModeConfig

MOBILE_MODE = ModeConfig(
    name="MOBILE",
    description="Mobile application security — Android and iOS",
    phases=ALL_PHASES,
    aggressiveness=3,
    scope_strict=True,
    mobile_focused=True,
    tools_priority=["apktool", "jadx", "frida", "objection", "mobsf"],
    report_format="MOBILE_SECURITY",
)
