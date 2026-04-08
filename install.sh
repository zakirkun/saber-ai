#!/usr/bin/env bash
# SABER-AI — installer (Poetry, saber-core lalu saber-cli)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

die() {
  echo "install.sh: $*" >&2
  exit 1
}

[[ -f "$ROOT/VERSION" ]] || die "VERSION tidak ditemukan — jalankan skrip dari root repo saber-ai."
[[ -d "$ROOT/saber-core" ]] || die "Folder saber-core tidak ditemukan."
[[ -d "$ROOT/saber-cli" ]] || die "Folder saber-cli tidak ditemukan."

SABER_VERSION="$(tr -d ' \t\r\n' < "$ROOT/VERSION")"
[[ -n "$SABER_VERSION" ]] || die "File VERSION kosong."

echo "==> SABER ${SABER_VERSION} — instalasi dependensi"

command -v python3 >/dev/null 2>&1 || die "python3 tidak ada di PATH (butuh Python 3.12+)."
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' \
  || die "Butuh Python 3.12 atau lebih baru (saat ini: $(python3 -V 2>&1))."

if command -v poetry >/dev/null 2>&1; then
  :
else
  echo "Poetry tidak ditemukan. Contoh instalasi cepat:" >&2
  echo "  curl -sSL https://install.python-poetry.org | python3 -" >&2
  die "Instal Poetry lalu jalankan ulang install.sh (lihat https://python-poetry.org/docs/#installation)."
fi

echo "==> poetry install (saber-core)"
(cd "$ROOT/saber-core" && poetry install --no-interaction)

echo "==> poetry install (saber-cli)"
(cd "$ROOT/saber-cli" && poetry install --no-interaction)

echo ""
echo "Selesai. Jalankan CLI dari saber-cli:"
echo "  cd \"$ROOT/saber-cli\" && poetry run saber --version"
echo "  cd \"$ROOT/saber-cli\" && poetry run saber start --help"
echo ""
echo "Opsional — image sandbox Kali (saber start bisa meng-up compose otomatis):"
echo "  cd \"$ROOT/docker\" && docker compose build kali-sandbox"
