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

- **System packages** — build tools, networking utilities, Python 3, Go, Node.js.
- **Kali repository tools** — nmap, masscan, subfinder, nuclei, sqlmap, ffuf,
  feroxbuster, hydra, wpscan, nikto, and dozens more.
- **Go tools** — httpx, katana, dnsx, gospider, dalfox, gau, waybackurls, and
  40+ additional binaries compiled from source.
- **Python tools (pipx)** — arjun, dirsearch, wafw00f, semgrep, shodan, ghauri,
  NetExec, and many others.
- **Node.js tools** — retire, eslint, wappalyzer, jwt-cracker.
- **Git-cloned tools** — LinkFinder, tplmap, Corsy, jwt_tool, CMSeeK, and more.
- **Pre-compiled binaries** — RustScan, kiterunner, Amass v3, x8, nrich.
- **Privilege escalation** — linpeas, pspy64.
- **Caido CLI** — in-container proxy setup via `caido-setup` script.
- **Self-signed CA** — for transparent proxy interception.

## Tool Inventory and Update Workflow

Treat `docker/containers/Dockerfile` as the **single canonical inventory** of
what is installed in the Kali sandbox image. The list above is intentionally
high-level; for exact package names, install commands, and versions, always
read `docker/containers/Dockerfile`.

Tool categories are organized in the Dockerfile exactly as implemented:

- **apt packages** — base/system/Kali repository installs in `apt-get install`
  blocks near the top of `docker/containers/Dockerfile`.
- **Go installs** — section anchored by the `# ── Go tools (latest from source) ──`
  comment in `docker/containers/Dockerfile`.
- **pipx installs** — section anchored by the `# ── Python tools ──` comment in
  `docker/containers/Dockerfile`.
- **npm global installs** — section anchored by the
  `# ── Node.js Tools & Linters ──` comment in `docker/containers/Dockerfile`.
- **git-cloned tools** — section anchored by the
  `# ── Additional tools from git ──` comment in `docker/containers/Dockerfile`.
- **pinned binaries** — explicit versioned downloads (for example Amass
  `v3.23.3`, x8 `v4.3.0`, kiterunner `v1.0.2`, nrich `0.4.2`, Caido CLI
  `v0.48.0`) in `docker/containers/Dockerfile`.

### Safe update process

1. **Edit only `docker/containers/Dockerfile` first**, then treat docs as
   secondary.
2. **Preserve intent of pinning vs floating versions**:
   - Keep known compatibility pins as fixed versions (for example Amass v3 in
     the Dockerfile comments/URL).
   - Use `@latest` only where the Dockerfile already intentionally tracks latest
     (many Go and npm lines).
   - If changing a pinned version, update both the URL/tag and any nearby
     explanatory comment.
3. **Rebuild image** after changes:

   ```bash
   cd docker
   docker compose build --no-cache kali-sandbox
   ```

4. **Validate tool availability** in the rebuilt container:

   ```bash
   docker compose up -d kali-sandbox
   docker exec saber-kali bash -lc "which httpx semgrep jwt-cracker amass && amass -version"
   docker exec saber-kali bash -lc "python3 --version && go version && node --version && npm --version"
   ```

5. **Spot-check pinned binaries and aliases** still resolve from
   `/usr/local/bin` (for example `amass`, `kiterunner`, `x8`, `nrich`,
   `caido-cli`).

### Non-Root User

The image creates a `pentester` user with passwordless sudo. All Go, pipx, and
npm tools are symlinked into `/usr/local/bin` so they are available regardless of
the shell's PATH configuration.

### Entrypoint

`docker/containers/docker-entrypoint.sh` keeps the container alive with
`sleep infinity` and ensures the workspace subdirectories exist on bind mounts.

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
