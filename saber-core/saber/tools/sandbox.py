"""Sandbox — workspace file I/O manager with path safety."""

from __future__ import annotations

from pathlib import Path

from saber.config import SaberConfig


class Sandbox:
    """Manages the per-session workspace directory with safe file I/O."""

    SUBDIRS = ("output", "scripts", "loot", "screenshots", "reports", "checklist")

    def __init__(self, config: SaberConfig, session_id: str) -> None:
        self.base = Path(config.workspace.base_dir).expanduser() / session_id
        self.session_id = session_id
        self.save_raw = config.workspace.save_raw_output

    def initialize(self) -> None:
        for sub in self.SUBDIRS:
            (self.base / sub).mkdir(parents=True, exist_ok=True)

    def _safe_path(self, relative: str) -> Path:
        resolved = (self.base / relative).resolve()
        if not str(resolved).startswith(str(self.base.resolve())):
            raise ValueError(f"Path traversal attempt: {relative}")
        return resolved

    def write(self, relative: str, content: str | bytes) -> Path:
        path = self._safe_path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def read(self, relative: str) -> str:
        return self._safe_path(relative).read_text(encoding="utf-8")

    def read_bytes(self, relative: str) -> bytes:
        return self._safe_path(relative).read_bytes()

    def exists(self, relative: str) -> bool:
        return self._safe_path(relative).exists()

    def list_dir(self, relative: str = "") -> list[str]:
        path = self._safe_path(relative)
        if not path.is_dir():
            return []
        return [p.name for p in sorted(path.iterdir())]

    def save_tool_output(self, tool_name: str, output: str, suffix: str = ".txt") -> Path:
        """Save raw tool output to the output/ directory."""
        import re
        from datetime import datetime, timezone

        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe = re.sub(r'[^A-Za-z0-9._-]+', "_", tool_name.strip())[:120] or "tool"
        filename = f"{safe}_{ts}{suffix}"
        return self.write(f"output/{filename}", output)

    def save_screenshot(self, name: str, data: bytes) -> Path:
        return self.write(f"screenshots/{name}", data)

    def save_script(self, name: str, content: str) -> Path:
        return self.write(f"scripts/{name}", content)

    def save_loot(self, name: str, content: str) -> Path:
        return self.write(f"loot/{name}", content)

    @property
    def output_dir(self) -> Path:
        return self.base / "output"

    @property
    def reports_dir(self) -> Path:
        return self.base / "reports"

    @property
    def screenshots_dir(self) -> Path:
        return self.base / "screenshots"
