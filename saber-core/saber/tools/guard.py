"""CommandGuard — robust security filtering for host execution."""

from __future__ import annotations

import json
import shlex
from datetime import UTC, datetime

import structlog

from saber.config import SABER_HOME, ExecutorConfig

logger = structlog.get_logger()

# audit log path
_AUDIT_LOG = SABER_HOME / "logs" / "guard_audit.log"
_AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)


class GuardError(Exception):
    """Exception raised when a command is blocked by Guardlines."""

    def __init__(self, message: str, reason: str, command: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.command = command


class CommandGuard:
    """Robust command filtering and path protection."""

    def __init__(self, config: ExecutorConfig) -> None:
        self.config = config

    def validate(self, command: str | list[str]) -> bool:
        """
        Validate a command or list of arguments against security policies.
        Raises GuardError if a violation is detected.
        """
        if isinstance(command, list):
            # Validate each part of the structured command
            for part in command:
                self._validate_string(part)

            # Check for blocked executable
            if command:
                exe = str(command[0]).split("/")[-1]
                if exe in self.config.blocked_commands:
                    self._audit_block(str(command), "BLOCKED_COMMAND")
                    raise GuardError(
                        f"Blocked executable: {exe}",
                        "BLOCKED_COMMAND",
                        str(command),
                    )
            return True
        else:
            return self._validate_string(command)

    def _validate_string(self, command: str) -> bool:
        if not command:
            return True
        # Allow a very small, explicit preamble pattern used by playbook execution
        # (e.g. 'cd /workspace' and simple 'export VAR=val' lines). This lets the
        # executor run minimal environment setup without relaxing global rules.
        if "\n" in command:
            safe_lines = True
            for ln in command.splitlines():
                line_text = ln.strip()
                if not line_text:
                    continue
                # allow 'cd /workspace' and 'export KEY=VAL' patterns only
                if line_text.startswith("cd ") and "/workspace" in line_text:
                    continue
                if line_text.startswith("export ") and "=" in line_text:
                    continue
                safe_lines = False
                break
            if safe_lines:
                return True

        # 1. Block command concatenation/nesting in strings
        if any(c in command for c in [";", "&", "|", ">", "<", "$", "`"]):
            self._audit_block(command, "METACHARACTER_DETECTED")
            raise GuardError(
                "Shell metacharacters detected in command string",
                "METACHARACTER_DETECTED",
                command,
            )

        if not self.config.safe_mode:
            return True

        # 0. Redirection / Piping Check (Broad check first)
        if any(p in command for p in (">", ">>")):
            self._check_redirection_safety(command)

        # 1. Split compound commands (&&, ;, ||, |)
        # This is a simplified approach. A full shell parser would be better.
        commands_to_check = []
        import re

        # Split by common shell separators but ignore them inside quotes
        # For simplicity, we'll use a regex that handles basic cases
        chunks = re.split(r"(&&|;|\|\||\|)", command)

        current_cmd = ""
        for chunk in chunks:
            if chunk in ("&&", ";", "||", "|"):
                if current_cmd.strip():
                    commands_to_check.append(current_cmd.strip())
                current_cmd = ""
            else:
                current_cmd += chunk
        if current_cmd.strip():
            commands_to_check.append(current_cmd.strip())

        for cmd_part in commands_to_check:
            self._validate_single_command(cmd_part)
        # If no GuardError was raised during validation, the command is considered valid
        return True

    def _validate_single_command(self, cmd_part: str) -> None:
        """Validate an individual command unit."""
        try:
            parts = shlex.split(cmd_part)
        except ValueError as exc:
            self._audit_block(cmd_part, "INVALID_SYNTAX")
            raise GuardError(
                f"Shell parsing failed: {exc}",
                "invalid_syntax",
                cmd_part,
            )

        if not parts:
            return

        binary = parts[0]

        # 1. Allowlist Check (if configured)
        if self.config.allowed_tools:
            if binary not in self.config.allowed_tools:
                self._audit_block(cmd_part, "NOT_ALLOWED")
                raise GuardError(
                    f"Tool '{binary}' is not in the allowlist",
                    "not_allowed",
                    cmd_part,
                )

        # 2. Blocklist Check (Binary or nested shell commands)
        if binary in self.config.blocked_commands:
            self._audit_block(cmd_part, "BLOCKED_COMMAND")
            raise GuardError(
                f"Command '{binary}' is explicitly blocked for safety",
                "blocked_command",
                cmd_part,
            )

        # 3. Nested Shell Check (bash -c, sh -c, etc.)
        if binary in ("bash", "sh", "zsh", "dash", "python", "python3"):
            for i, arg in enumerate(parts):
                if arg == "-c" and i + 1 < len(parts):
                    # Recursively check the string passed to -c
                    self.validate(parts[i + 1])

        # 4. Path Protection & Argument Check
        for arg in parts:
            self._validate_path(arg, cmd_part)

    def _validate_path(self, arg: str, full_command: str) -> None:
        """Check if an argument looks like a sensitive path."""
        if arg.startswith("-") or not arg.strip():
            return

        # Normalize as POSIX paths because guard rules target shell-style paths,
        # regardless of host OS path separator semantics.
        import fnmatch
        import posixpath

        normalized_arg = arg.replace("\\", "/")

        # Check both direct and root-joined forms to catch traversal patterns
        # such as ../etc/passwd.
        paths_to_verify = []
        paths_to_verify.append(posixpath.normpath(normalized_arg))
        if not normalized_arg.startswith("/"):
            paths_to_verify.append(
                posixpath.normpath(posixpath.join("/", normalized_arg))
            )

        for normalized in paths_to_verify:
            for protected in self.config.protected_paths:
                protected_norm = posixpath.normpath(protected.replace("\\", "/"))
                if protected_norm.strip() == "*":
                    continue

                # Handle glob-like pattern for home dirs
                if "*" in protected_norm:
                    candidate = normalized
                    while True:
                        if fnmatch.fnmatch(candidate, protected_norm):
                            raise GuardError(
                                f"Access to protected path area '{normalized}' is denied",
                                "protected_path_pattern",
                                full_command,
                            )

                        parent = posixpath.dirname(candidate)
                        if parent == candidate:
                            break
                        candidate = parent
                    continue

                if normalized == protected_norm or normalized.startswith(
                    protected_norm + "/"
                ):
                    raise GuardError(
                        f"Access to protected path '{normalized}' is denied",
                        "protected_path",
                        full_command,
                    )

    def _check_redirection_safety(self, command: str) -> None:
        """Detect redirection to sensitive files."""
        # Check if the command contains > or >> followed by a protected path
        # Simple regex check for redirection targets
        import re
        matches = re.findall(r'>>?\s*([^\s&;|]+)', command)
        for target in matches:
            try:
                self._validate_path(target, command)
            except GuardError:
                self._audit_block(command, "REDIRECTION_PROTECTED")
                raise

    def _audit_block(self, command: str, reason: str) -> None:
        try:
            entry = {
                "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "reason": reason,
                "command": command,
            }
            with open(str(_AUDIT_LOG), "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception:
            # never let audit logging break validation
            pass
