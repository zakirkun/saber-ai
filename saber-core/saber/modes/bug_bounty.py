"""BUG BOUNTY mode — responsible disclosure / bug bounty hunting."""

from saber.modes.registry import ModeConfig

BUG_BOUNTY_MODE = ModeConfig(
    name="BUG_BOUNTY",
    description="Responsible disclosure / bug bounty hunting",
    phases=["RECON", "ANALYZE", "EXPLOIT", "REPORT"],
    aggressiveness=2,
    scope_strict=True,
    safe_mode=True,
    pii_masking=True,
    report_format="BUGBOUNTY_H1",
    default_checklist="bug_bounty_program",
)
