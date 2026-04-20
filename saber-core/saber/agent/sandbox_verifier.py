from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from typing import List, Optional

from saber.config import SaberConfig


@dataclass
class Verdict:
    decision: str  # 'allow', 'review', 'deny'
    reasons: List[str] = field(default_factory=list)


class SandboxVerifier:
    """Simple sandbox verifier with static rules and optional dry-run harness.

    This class implements a conservative set of static checks to detect obvious
    destructive or risky payloads. It is intentionally opinionated and should
    be extended for project needs.
    """

    DEFAULT_BANNED_TOOLS = [
        "rm",
        "dd",
        "mkfs",
        "cryptsetup",
        "shutdown",
        "reboot",
        "chmod",
        "chown",
    ]

    DEFAULT_BANNED_PATTERNS = [
        r"rm\s+-rf\s+/",
        r":\s*>\s*/",
        r"nc\s+.*-e",
        r"wget\s+.*\|\s*sh",
        r"curl\s+.*\|\s*sh",
    ]

    def __init__(self, config: Optional[SaberConfig] = None) -> None:
        self.config = config or SaberConfig()
        self.banned_tools = list(self.DEFAULT_BANNED_TOOLS)
        self.banned_patterns = [re.compile(p, re.IGNORECASE) for p in self.DEFAULT_BANNED_PATTERNS]

    def verify(self, script: str, context: Optional[dict] = None) -> Verdict:
        """Run static checks and return a Verdict.

        `script` may be a single command or multi-line script. `context` is
        optional additional information (target, session, etc.).
        """
        reasons: List[str] = []

        if not script or not script.strip():
            return Verdict(decision="allow")

        # 1. Check length
        if len(script) > 10000:
            reasons.append("script_too_long")

        # 2. Check for banned tools invoked directly
        tokens = re.findall(r"\b([a-zA-Z0-9_\-]+)\b", script)
        for t in tokens:
            if t in self.banned_tools:
                reasons.append(f"banned_tool:{t}")

        # 3. Check for banned regex patterns
        for patt in self.banned_patterns:
            if patt.search(script):
                reasons.append(f"banned_pattern:{patt.pattern}")

        # 4. Heuristic: too many redirects / piping
        if script.count("|") + script.count(">") + script.count("<") > 5:
            reasons.append("excessive_piping_or_redirection")

        if reasons:
            return Verdict(decision="deny", reasons=reasons)

        return Verdict(decision="allow")

    def dry_run_in_ephemeral_container(self, script: str, timeout: int = 5) -> Verdict:
        """Attempt a dry-run in an ephemeral docker container.

        This is best-effort and requires `docker` to be available. The container
        is run with network disabled and limited privileges. If docker is not
        present, the method returns a `review` verdict.
        """
        if shutil.which("docker") is None:
            return Verdict(decision="review", reasons=["docker_missing"])

        # For safety, use a minimal image and run the script in /tmp.
        # The implementation is intentionally conservative: we do not attempt to
        # mount host dirs or provide elevated privileges.
        import subprocess
        try:
            proc = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--read-only",
                    "--workdir",
                    "/tmp",
                    "--entrypoint",
                    "/bin/sh",
                    "alpine:3.18",
                    "-c",
                    script,
                ],
                capture_output=True,
                timeout=timeout,
                text=True,
            )
        except Exception as exc:
            return Verdict(decision="review", reasons=[f"dryrun_failed:{exc}"])

        # If exit code is non-zero we flag for review; zero is allowed but not definitive.
        if proc.returncode != 0:
            return Verdict(decision="review", reasons=[f"dryrun_nonzero:{proc.returncode}", proc.stderr[:512]])

        return Verdict(decision="allow")


__all__ = ["SandboxVerifier", "Verdict"]

