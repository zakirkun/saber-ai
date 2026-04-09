"""ASCII art banner for SABER."""

from rich.console import Console
from rich.text import Text

from saber import __version__

BANNER_TEMPLATE = r"""

   ____    _    ____  _____ ____
  / ___|  / \  | __ )| ____|  _ \
  \___ \ / _ \ |  _ \|  _| | |_) |
   ___) / ___ \| |_) | |___|  _ <
  |____/_/   \_\____/|_____|_| \_\

  Autonomous AI Penetration Testing Agent
  v{version} — Educational & Authorized Use Only
"""


def _banner_text() -> str:
    return BANNER_TEMPLATE.format(version=__version__).strip()

BANNER_COLORS = ["bright_green", "bright_cyan", "bright_green", "bright_cyan", "bright_green"]


def print_banner() -> None:
    console = Console()
    lines = _banner_text().split("\n")
    for i, line in enumerate(lines):
        color = BANNER_COLORS[i % len(BANNER_COLORS)]
        if i >= len(lines) - 2:
            color = "dim"
        text = Text(line)
        text.stylize(color)
        console.print(text)
    console.print()
