# Docker Infrastructure

This guide covers the Docker Compose stack, the Kali sandbox image, companion
services, and operational procedures.

---

## Overview

SABER relies on four containerised services:

| Service | Image | Port(s) | Purpose |
|---------|-------|---------|---------|
| `kali-sandbox` | `saber-kali:latest` (built locally) | host networking | Offensive tool execution sandbox |
| `caido` | `caido/caido:latest` | 8080, 7070 | Intercepting web proxy |
| `searxng` | `searxng/searxng:latest` | 8888 | Meta-search engine for OSINT queries |
| `chromadb` | `chromadb/chroma:latest` | 8000 | Vector database for long-term memory |

The Compose file is located at `docker/docker-compose.yml`.

---

## Building the Kali Sandbox

```bash
cd docker
docker compose build kali-sandbox
```

The Dockerfile (`docker/containers/Dockerfile`) is based on the
[airecon-promax container layout](https://github.com/yuusha-project/airecon-promax/tree/main/airecon/containers)
and installs:

- **System/runtime dependencies** — build chain, networking utilities, Python, Go, Node.js, Chromium, NSS libraries.
- **Kali apt tools** — reconnaissance, scanning, web, AD/SMB, exploitation, and cracking tools (for example: nmap, nuclei, ffuf, sqlmap, hydra, hashcat, john, zaproxy, responder).
- **Go tools (latest at build time)** — ProjectDiscovery, Tomnomnom, fuzzing, JS analysis, cloud and misconfiguration tooling (for example: httpx, katana, dnsx, dalfox, waybackurls, urlfinder, misconfig-mapper, fingerprintx).
- **Python tools via pipx** — API, cloud, fuzzing, and validation utilities (for example: arjun, dirsearch, semgrep, shodan, ghauri, NetExec, scoutsuite, schemathesis).
- **Node.js tooling** — retire, eslint, js-beautify, jshint, wappalyzer, jwt-cracker.
- **Git-sourced frameworks** — LinkFinder, tplmap, Corsy, jwt_tool, GraphQLmap, CMSeeK, and others.
- **Precompiled binaries** — RustScan, kiterunner, Amass (v3 compatibility pin), x8, nrich, Trivy, Trufflehog.
- **Privilege-escalation helpers** — linpeas, pspy64.
- **Caido CLI + setup helper** — in-container proxy setup via `caido-setup` script.
- **Self-signed CA** — for transparent proxy interception.

### Non-Root User

The image creates a `pentester` user with passwordless sudo. All Go, pipx, and
npm tools are symlinked into `/usr/local/bin` so they are available regardless of
the shell's PATH configuration.

### Entrypoint

`docker/containers/docker-entrypoint.sh` keeps the container alive with
`sleep infinity` and ensures the workspace subdirectories exist on bind mounts.

---

## Tool Update Workflow

Refresh to the latest available tool versions by rebuilding the sandbox image:

```bash
cd docker
docker compose build --pull --no-cache kali-sandbox
```

After the container is running, optional in-container refresh commands:

```bash
docker exec -u pentester saber-kali nuclei -update-templates
docker exec -u pentester saber-kali pipx upgrade-all
```

Use these when you want rapid updates between full image rebuilds.

---

## Starting the Stack

### Automatic (Recommended)

`saber start` automatically detects and starts the Compose stack before opening
the TUI. It works as follows:

1. Resolves the Compose file: environment variable `SABER_DOCKER_COMPOSE`, then
   `docker.compose_file` in config, then walks from the current directory upward
   looking for `docker/docker-compose.yml`.
2. Runs `docker info` to verify the Docker daemon is reachable.
3. Compares expected services (`docker compose config --services`) against running
   services (`docker compose ps --status running`).
4. If any services are missing, runs `docker compose up -d`.

To bypass: `saber start --skip-compose`.

### Manual

```bash
cd docker
docker compose up -d
docker compose ps          # verify all services are running
```

---

## Auto-Build

If the `saber-kali:latest` image is not present locally and `docker.auto_build`
is `true` (the default), the `DockerExecutor` will attempt to build it
automatically when `ensure_container()` is called. It searches for the build
context in the same order as the Compose file resolver.

To disable: set `docker.auto_build` to `false` in `~/.saber/config.json`.

---

## Caido In-Container Setup

The Kali image includes the Caido CLI binary. To start Caido inside the sandbox
(rather than as a separate Docker service), run:

```bash
docker exec -u root saber-kali caido-setup
```

This script:
1. Starts `caido-cli` on port **48080** with the sandbox CA certificate.
2. Authenticates as a guest and obtains an API access token.
3. Creates a temporary project named `saber_sandbox`.
4. Injects the CA into the Chromium NSS trust store.

---

## SearXNG Configuration

A template SearXNG settings file is provided at `docker/containers/settings.yml`.
To use it, copy it to the bind-mount path before starting the stack:

```bash
mkdir -p ~/.saber/searxng
cp docker/containers/settings.yml ~/.saber/searxng/settings.yml
```

The template enables Google, Bing, DuckDuckGo, Brave, Startpage, GitHub,
StackOverflow, Reddit, Google Scholar, and Google News with JSON output format.

---

## Volume Mounts

| Host Path | Container Path | Service |
|-----------|----------------|---------|
| `~/.saber/workspace` | `/workspace` | kali-sandbox |
| `~/.saber/caido` | `/root/.config/caido` | caido |
| `~/.saber/searxng` | `/etc/searxng` | searxng |
| `~/.saber/chromadb` | `/chroma/chroma` | chromadb |

---

## Health Monitoring

The `DockerExecutor` monitors the Kali sandbox continuously:

- **Startup gate** — three consecutive `echo healthcheck` passes required.
- **Runtime checks** — `is_healthy()` is called before each agent iteration.
- **Container-gone detection** — recognises OOM kills, broken pipes, daemon
  errors, and container removal events.
- **Post-mortem** — maps exit codes to causes (137 → OOM, 139 → segfault).
- **Auto-recovery** — removes the crashed container and re-creates it with
  exponential back-off (up to 30 seconds between attempts).

---

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `unable to locate package sudo` | Stale Kali package index | Rebuild with `docker compose build --no-cache kali-sandbox` |
| Container exits immediately | Entrypoint missing or not executable | Verify `docker-entrypoint.sh` has `chmod +x` and Unix line endings |
| `ImageNotFound` on start | Image not built; auto-build context not found | Run `docker compose build kali-sandbox` or set `SABER_DOCKER_BUILD_CONTEXT` |
| ChromaDB connection refused | Service not running | `docker compose up -d chromadb` |
| Caido API timeout | Caido not started or port conflict | Check `docker compose logs caido` |
