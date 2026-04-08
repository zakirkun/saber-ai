"""ASCII art banner for SABER."""

from rich.console import Console
from rich.text import Text

BANNER = r"""
   ____    _    ____  _____ ____
  / ___|  / \  | __ )| ____|  _ \
  \___ \ / _ \ |  _ \|  _| | |_) |
   ___) / ___ \| |_) | |___|  _ <
  |____/_/   \_\____/|_____|_| \_\

  Autonomous AI Penetration Testing Agent
  v0.1.0 — Educational & Authorized Use Only
"""

BANNER_COLORS = ["bright_green", "bright_cyan", "bright_green", "bright_cyan", "bright_green"]


def print_banner() -> None:
    console = Console()
    lines = BANNER.strip().split("\n")
    for i, line in enumerate(lines):
        color = BANNER_COLORS[i % len(BANNER_COLORS)]
        if i >= len(lines) - 2:
            color = "dim"
        text = Text(line)
        text.stylize(color)
        console.print(text)
    console.print()
