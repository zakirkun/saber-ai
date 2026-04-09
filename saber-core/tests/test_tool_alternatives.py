from saber.agent.tool_alternatives import suggest_alternative_cli_tools


def test_suggest_alternatives_for_waybackurls_recon() -> None:
    hint = suggest_alternative_cli_tools("waybackurls", "RECON", limit=6)
    assert hint is not None
    parts = [p.strip() for p in hint.split(",")]
    assert "gau" in parts or "katana" in parts
