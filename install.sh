#!/usr/bin/env bash
# SABER-AI — installer (Poetry: saber-core, then saber-cli)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

die() {
  echo "install.sh: $*" >&2
  exit 1
}

[[ -f "$ROOT/VERSION" ]] || die "VERSION not found — run this script from the saber-ai repository root."
[[ -d "$ROOT/saber-core" ]] || die "Directory saber-core not found."
[[ -d "$ROOT/saber-cli" ]] || die "Directory saber-cli not found."

SABER_VERSION="$(tr -d ' \t\r\n' < "$ROOT/VERSION")"
[[ -n "$SABER_VERSION" ]] || die "VERSION file is empty."

echo "==> SABER ${SABER_VERSION} — installing dependencies"

command -v python3 >/dev/null 2>&1 || die "python3 is not on PATH (Python 3.12+ required)."
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' \
  || die "Python 3.12 or newer is required (current: $(python3 -V 2>&1))."

if command -v poetry >/dev/null 2>&1; then
  :
else
  echo "Poetry was not found. Quick install example:" >&2
  echo "  curl -sSL https://install.python-poetry.org | python3 -" >&2
  die "Install Poetry, then re-run install.sh (see https://python-poetry.org/docs/#installation)."
fi

echo "==> poetry install (saber-core)"
(cd "$ROOT/saber-core" && poetry install --no-interaction)

echo "==> poetry install (saber-cli)"
(cd "$ROOT/saber-cli" && poetry install --no-interaction)

echo ""
echo "Done. Run the CLI from saber-cli:"
echo "  cd \"$ROOT/saber-cli\" && poetry run saber --version"
echo "  cd \"$ROOT/saber-cli\" && poetry run saber start --help"
echo ""
echo "Optional — build the Kali sandbox image (saber start may bring compose up automatically):"
echo "  cd \"$ROOT/docker\" && docker compose build kali-sandbox"
