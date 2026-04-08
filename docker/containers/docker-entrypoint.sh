#!/bin/bash
# SABER Kali sandbox entrypoint (pattern from airecon-promax/containers).
# Keeps the container alive for docker exec / DockerExecutor.
set -e

echo "[saber-sandbox] Container started."
echo "[saber-sandbox] Tools ready at: $(date)"

# Bind-mounted /workspace may hide image-created subdirs; ensure layout exists.
mkdir -p /workspace/output /workspace/tools /workspace/vulnerabilities || true

# Chromium CDP is started lazily by the agent when browser tooling is used.

exec sleep infinity
