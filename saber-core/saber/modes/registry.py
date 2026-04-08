"""ModeRegistry — mode definitions and configuration."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ModeConfig:
    name: str
    description: str
    phases: list[str]
    aggressiveness: int = 3
    scope_strict: bool = True
    report_format: str = "PTES"
    default_checklist: str = ""
    stealth_mode: bool = False
    offensive_tools_disabled: bool = False
    safe_mode: bool = False
    passive_only: bool = False
    pii_masking: bool = False
    api_focused: bool = False
    cloud_tools: bool = False
    mobile_focused: bool = False
    insider_context: bool = False
    tools_priority: list[str] = field(default_factory=list)
    ctf_categories: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)


ALL_PHASES = ["RECON", "ANALYZE", "EXPLOIT", "POST_EXPLOIT", "CLEANUP", "REPORT"]


class ModeRegistry:
    """Manages all operation modes."""

    def __init__(self) -> None:
        self._modes: dict[str, ModeConfig] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        from saber.modes.pentest import PENTEST_MODE
        from saber.modes.red_team import RED_TEAM_MODE
        from saber.modes.blue_team import BLUE_TEAM_MODE
        from saber.modes.ctf import CTF_MODE
        from saber.modes.gray import GRAY_MODE
        from saber.modes.bug_bounty import BUG_BOUNTY_MODE
        from saber.modes.osint import OSINT_MODE
        from saber.modes.api import API_MODE
        from saber.modes.cloud import CLOUD_MODE
        from saber.modes.mobile import MOBILE_MODE

        for mode in [
            PENTEST_MODE, RED_TEAM_MODE, BLUE_TEAM_MODE, CTF_MODE,
            GRAY_MODE, BUG_BOUNTY_MODE, OSINT_MODE, API_MODE,
            CLOUD_MODE, MOBILE_MODE,
        ]:
            self._modes[mode.name] = mode

    def get(self, name: str) -> ModeConfig | None:
        return self._modes.get(name.upper())

    def list_all(self) -> list[ModeConfig]:
        return list(self._modes.values())

    def register(self, mode: ModeConfig) -> None:
        self._modes[mode.name] = mode

    @property
    def names(self) -> list[str]:
        return list(self._modes.keys())
