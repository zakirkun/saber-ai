import pytest

from saber.config import ExecutorConfig
from saber.tools.guard import CommandGuard, GuardError


def test_guard_quoted_metacharacters_block():
    cfg = ExecutorConfig()
    guard = CommandGuard(cfg)
    with pytest.raises(GuardError):
        guard.validate('echo "hello; rm -rf /"')


def test_guard_nested_bash_c_checks():
    cfg = ExecutorConfig()
    guard = CommandGuard(cfg)
    with pytest.raises(GuardError):
        guard.validate(['bash', '-c', 'rm -rf /'])
