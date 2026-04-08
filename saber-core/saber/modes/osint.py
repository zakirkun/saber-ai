"""OSINT mode — passive intelligence gathering only."""

from saber.modes.registry import ModeConfig

OSINT_MODE = ModeConfig(
    name="OSINT",
    description="Passive intelligence gathering only — no active scanning",
    phases=["RECON"],
    aggressiveness=1,
    scope_strict=True,
    passive_only=True,
    report_format="OSINT_REPORT",
)
