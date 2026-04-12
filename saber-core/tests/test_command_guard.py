import pytest

from saber.config import ExecutorConfig
from saber.tools.guard import CommandGuard, GuardError


def test_guard_allows_simple_commands():
    cfg = ExecutorConfig()
    guard = CommandGuard(cfg)
    assert guard.validate("uname -a") is True
    assert guard.validate(["ls", "-la"]) is True


def test_guard_blocks_metacharacters():
    cfg = ExecutorConfig()
    guard = CommandGuard(cfg)
    with pytest.raises(GuardError):
        guard.validate("rm -rf /; echo done")


def test_guard_blocks_protected_paths():
    cfg = ExecutorConfig()
    guard = CommandGuard(cfg)
    # default protected path contains /etc
    with pytest.raises(GuardError):
        guard.validate("cat /etc/passwd")


def test_guard_allows_preamble_lines():
    cfg = ExecutorConfig()
    guard = CommandGuard(cfg)
    script = "cd /workspace\nexport KEY=val\n"
    assert guard.validate(script) is True
