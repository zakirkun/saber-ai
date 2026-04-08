"""GRAY BOX mode — partial insider knowledge."""

from saber.modes.registry import ALL_PHASES, ModeConfig

GRAY_MODE = ModeConfig(
    name="GRAY",
    description="Gray-box test with partial insider knowledge",
    phases=ALL_PHASES,
    aggressiveness=3,
    scope_strict=True,
    insider_context=True,
    report_format="PENTEST_GRAY",
)
