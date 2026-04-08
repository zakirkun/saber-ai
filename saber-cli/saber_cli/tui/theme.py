"""SABER Textual theme — high-contrast terminal HUD aesthetic."""

from __future__ import annotations

from textual.theme import Theme

SABER_THEME = Theme(
    name="saber",
    primary="#00ff88",
    secondary="#00d4ff",
    accent="#ff6b35",
    warning="#ffd93d",
    error="#ff3366",
    success="#00ff88",
    foreground="#e8eaef",
    background="#07080d",
    surface="#11131c",
    panel="#1a1d2e",
    boost="#14182a",
    dark=True,
    variables={
        "footer-key-foreground": "#00ff88",
        "block-cursor-background": "#00ff88",
        "block-cursor-foreground": "#07080d",
        "button-color-foreground": "#07080d",
    },
)
