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
- **Kali repository tools** — nmap/ncat, masscan, subfinder, naabu, nuclei,
  sqlmap, ffuf, feroxbuster, dnsrecon/dnsenum, nikto, wpscan, whatweb,
  joomscan, hydra, medusa, hashcat, john, wafw00f, zaproxy, sublist3r,
  massdns, seclists, assetfinder, findomain, responder, smbclient, impacket,
  enum4linux, and commix.
- **Go tools** — projectdiscovery tools (httpx, katana, dnsx, tlsx, shuffledns,
  urlfinder, interactsh-client), reconnaissance/content tools (waybackurls,
  httprobe, gau, gospider, hakrawler, csprecon, subjs), web testing utilities
  (dalfox, kxss, crlfuzz, qsreplace, jsleak, jsluice), infrastructure helpers
  (ligolo-ng, chisel, fingerprintx, vhostfinder, misconfig-mapper), and
  security tooling including gitleaks and stratus.
- **Python tools (pipx)** — arjun, dirsearch, wafw00f, wapiti3, semgrep,
  bandit, shodan, waymore, inql, git-dumper, s3scanner, festin, ghauri, pacu,
  scoutsuite, NetExec, cloud_enum, Interlace, GQLSpection, xnLinkFinder,
  xnldorker, porch-pirate, cewler, wfuzz, whatwaf, XSStrike, SSTImap, smuggler,
  and schemathesis.
- **Node.js tools** — retire, eslint, js-beautify, jshint, wappalyzer,
  jwt-cracker.
- **Git-cloned tools** — JS-Snooper, jsniper.sh, jwt_tool, tplmap, cloudsploit,
  Corsy, testssl.sh, Gf-Patterns, LinkFinder, JS-Scan, GraphQLmap, GitHunter,
  CMSeeK, SwaggerSpy, param-miner, and additional helper repositories.
- **Pre-compiled binaries** — RustScan, kiterunner, Amass v3, x8, nrich.
- **Privilege escalation** — linpeas, pspy64.
- **Secret/cloud security utilities** — trivy, trufflehog, git-secrets, and a
  `stratus-red-team` alias that points to the installed `stratus` binary.
- **Caido CLI** — in-container proxy setup via `caido-setup` script.
- **Self-signed CA** — for transparent proxy interception.

### Kali repository tools

Installed via `apt-get` from Kali repositories: reconnaissance and web tools
(`nmap`, `masscan`, `subfinder`, `naabu`, `nuclei`, `sqlmap`, `ffuf`,
`feroxbuster`, `nikto`, `wpscan`, `whatweb`, `joomscan`), DNS/support tools
(`dnsrecon`, `dnsenum`, `massdns`, `seclists`), password/offensive tooling
(`hydra`, `medusa`, `hashcat`, `john`), and AD/SMB/pivot tooling
(`responder`, `smbclient`, `impacket-scripts`, `enum4linux`, `commix`).

### Go tools

Installed with `go install` and copied into `/usr/local/bin`, including
projectdiscovery binaries (`httpx`, `katana`, `dnsx`, `tlsx`, `shuffledns`,
`urlfinder`, `interactsh-client`), recon/web tooling (`gospider`, `gau`,
`waybackurls`, `hakrawler`, `dalfox`, `kxss`, `crlfuzz`, `jsleak`, `jsluice`),
and infrastructure/security utilities (`ligolo-ng`, `chisel`, `fingerprintx`,
`misconfig-mapper`, `gitleaks`, `stratus`).

### Python tools (pipx)

Installed via `pipx` and symlinked globally: `arjun`, `dirsearch`, `wafw00f`,
`wapiti3`, `semgrep`, `bandit`, `shodan`, `waymore`, `inql`, `git-dumper`,
`s3scanner`, `ghauri`, `pacu`, `scoutsuite`, `NetExec`, `cloud_enum`,
`Interlace`, `GQLSpection`, `xnLinkFinder`, `xnldorker`, `wfuzz`, `whatwaf`,
`XSStrike`, `SSTImap`, `smuggler`, and `schemathesis`.

### Node.js tools

Installed globally with npm: `retire`, `eslint`, `js-beautify`, `jshint`,
`wappalyzer`, and `jwt-cracker`.

### Git-cloned tools

Cloned under `/home/pentester/tools` and exposed where possible via symlinks:
`JS-Snooper`, `jsniper.sh`, `jwt_tool`, `tplmap`, `cloudsploit`, `Corsy`,
`testssl.sh`, `Gf-Patterns`, `LinkFinder`, `JS-Scan`, `GraphQLmap`,
`GitHunter`, `CMSeeK`, `SwaggerSpy`, `param-miner`, and other helper repos.

### Tool Inventory Maintenance Note

`docker/containers/Dockerfile` is the authoritative inventory for installed
tools. When package, `go install`, `pipx`, npm, git-clone, or security-utility
install blocks are changed in that Dockerfile, this document should be updated
in the same pull request.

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
