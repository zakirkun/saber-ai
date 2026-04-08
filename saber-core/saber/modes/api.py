"""API SECURITY mode — REST, GraphQL, gRPC, WebSocket testing."""

from saber.modes.registry import ModeConfig

API_MODE = ModeConfig(
    name="API",
    description="API security testing (REST, GraphQL, gRPC, WebSocket)",
    phases=["RECON", "ANALYZE", "EXPLOIT", "REPORT"],
    aggressiveness=3,
    scope_strict=True,
    api_focused=True,
    tools_priority=["schemathesis", "nuclei", "arjun", "dalfox"],
    report_format="API_SECURITY",
)
