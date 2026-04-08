"""CTF mode — capture-the-flag jeopardy and attack/defend."""

from saber.modes.registry import ModeConfig

CTF_MODE = ModeConfig(
    name="CTF",
    description="CTF challenge solving — jeopardy and attack/defend",
    phases=["RECON", "ANALYZE", "EXPLOIT"],
    aggressiveness=4,
    scope_strict=False,
    report_format="CTF_WRITEUP",
    ctf_categories=["web", "pwn", "crypto", "forensics", "misc", "rev"],
)
