from saber.agent.sandbox_verifier import SandboxVerifier


def test_verifier_denies_rm_risk():
    sv = SandboxVerifier()
    v = sv.verify("rm -rf /")
    assert v.decision == "deny"
    assert any("banned_tool:rm" in r or "banned_pattern" in r for r in v.reasons)


def test_verifier_allows_simple_safe():
    sv = SandboxVerifier()
    v = sv.verify("uname -a")
    assert v.decision == "allow"
