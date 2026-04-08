"""RED TEAM mode — adversarial simulation with stealth and persistence."""

from saber.modes.registry import ALL_PHASES, ModeConfig

RED_TEAM_MODE = ModeConfig(
    name="RED_TEAM",
    description="Adversarial simulation — stealth, persistence, lateral movement",
    phases=ALL_PHASES + ["LATERAL_MOVEMENT", "PERSISTENCE"],
    aggressiveness=5,
    scope_strict=True,
    stealth_mode=True,
    report_format="MITRE_ATT&CK",
    default_checklist="red_team_ops",
)
