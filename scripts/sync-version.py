#!/usr/bin/env python3
"""Sync the semver in the repository root VERSION file to saber/_version.py and both pyproject.toml files."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    version_file = root / "VERSION"
    if not version_file.is_file():
        print(f"Missing {version_file}", file=sys.stderr)
        return 1
    ver = version_file.read_text(encoding="utf-8").strip()
    if not ver or "\n" in ver or " " in ver:
        print("VERSION must be a single semver line (e.g. 0.1.0)", file=sys.stderr)
        return 1

    vpath = root / "saber-core" / "saber" / "_version.py"
    vpath.write_text(
        '"""Package version (synced from repository root VERSION; run scripts/sync-version.py)."""\n\n'
        f'__version__ = "{ver}"\n',
        encoding="utf-8",
    )

    for rel in ("saber-core/pyproject.toml", "saber-cli/pyproject.toml"):
        p = root / rel
        text = p.read_text(encoding="utf-8")
        new_text, n = re.subn(
            r'^version = "[^"]+"',
            f'version = "{ver}"',
            text,
            count=1,
            flags=re.MULTILINE,
        )
        if n != 1:
            print(f"Could not update version in {p}", file=sys.stderr)
            return 1
        p.write_text(new_text, encoding="utf-8")

    print(f"Synced version {ver}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
