# Installation Guide

This guide covers a clean, production-style setup for SABER from source.

## 1) Requirements

| Dependency | Recommended | Why it is needed |
|------------|-------------|------------------|
| Python | 3.12+ | Runtime for `saber-core` and `saber-cli` |
| Poetry | 1.8+ | Dependency and packaging workflow |
| Docker Engine | 24+ | Kali sandbox executor and companion services |
| Docker Compose | v2 | Multi-service stack orchestration |

Notes:
- The repository contains two Poetry packages: `saber-core/` and `saber-cli/`.
- Do not run `poetry install` from repo root; run it in each package directory.

## 2) Clone the repository

```bash
git clone https://github.com/zakirkun/saber-ai.git
cd saber-ai
```

## 3) Prepare Python environment

```bash
python -m venv .venv
```

Activate the environment:

- Linux/macOS:

```bash
source .venv/bin/activate
```

- Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

## 4) Install dependencies

Install each package independently:

```bash
cd saber-core
poetry install

cd ../saber-cli
poetry install
```

Optional: keep Poetry virtual environments in each package directory.

```bash
poetry config virtualenvs.in-project true --local
```

## 5) Build the Docker sandbox stack

Build the Kali image once before first heavy usage:

```bash
cd ../docker
docker compose build kali-sandbox
```

This image build can take significant time on the first run.

## 6) Run initial configuration

Use the wizard to configure AI provider credentials and runtime preferences:

```bash
saber config wizard
```

Minimal setup:

```bash
saber config wizard --quick
```

Configuration file location:

- `~/.saber/config.json`

## 7) Verify installation

From an environment where `saber` is available:

```bash
saber --version
saber config show
```

If `saber` is not on PATH, run via Poetry from `saber-cli/`:

```bash
cd saber-cli
poetry run saber --version
poetry run saber config show
```

Sanity test interactive startup:

```bash
saber start --target example.com --plain
```

Sanity test autonomous startup:

```bash
saber start --target example.com --plain
# inside the prompt:
autonomous --mode stealth --output report.json
```

## 8) Optional: skip compose auto-start

By default, `saber start` can auto-start Docker Compose when
`docker.compose_auto_up` is enabled in config. If you manage containers manually:

```bash
saber start --target example.com --skip-compose
# inside the prompt:
autonomous --skip-compose
```

## Troubleshooting

### `poetry install` fails at repository root

Run package installs from:

- `saber-core/`
- `saber-cli/`

### Docker compose not detected

Confirm Docker is running and the compose plugin is available:

```bash
docker --version
docker compose version
```

### Missing API credentials

Set credentials with either:

- `saber config wizard`
- `saber config set ai.providers.<provider>.api_key <value>`

## Next steps

- Read `docs/usage.md` for day-to-day command workflows.
- Read `docs/features.md` for a capability overview.
- Read `docs/docker.md` for stack internals and compose troubleshooting.
