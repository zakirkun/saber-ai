"""Configuration schema and loader for SABER (~/.saber/config.json)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

SABER_HOME = Path.home() / ".saber"
CONFIG_PATH = SABER_HOME / "config.json"


class AnthropicProviderConfig(BaseModel):
    api_key: str = ""
    model: str = "claude-sonnet-4-20250514"
    thinking_model: str = "claude-sonnet-4-20250514"
    max_tokens: int = 32_000
    extended_thinking: bool = True


class OpenAIProviderConfig(BaseModel):
    api_key: str = ""
    model: str = "gpt-4o"
    max_tokens: int = 16_000


class GroqProviderConfig(BaseModel):
    api_key: str = ""
    model: str = "llama3-70b-8192"


class OllamaProviderConfig(BaseModel):
    url: str = "http://127.0.0.1:11434"
    model: str = "qwen3:32b"
    num_ctx: int = 131_072
    temperature: float = 0.15


class XAIProviderConfig(BaseModel):
    api_key: str = ""
    model: str = "grok-4.20-multi-agent"
    #: For model grok-4.20-multi-agent (or any id containing "multi-agent"), Saber uses the
    #: xAI Responses API. Maps to OpenAI-SDK `reasoning.effort`: low/medium ≈ 4 agents,
    #: high/xhigh ≈ 16 agents per xAI docs.
    multi_agent_effort: str = "high"
    #: Optional built-in server tools: web_search, x_search, code_execution, collections_search
    multi_agent_builtin_tools: list[str] = Field(default_factory=list)


class GeminiProviderConfig(BaseModel):
    api_key: str = ""
    model: str = "gemini-2.0-flash"


class ProvidersConfig(BaseModel):
    anthropic: AnthropicProviderConfig = Field(default_factory=AnthropicProviderConfig)
    openai: OpenAIProviderConfig = Field(default_factory=OpenAIProviderConfig)
    groq: GroqProviderConfig = Field(default_factory=GroqProviderConfig)
    ollama: OllamaProviderConfig = Field(default_factory=OllamaProviderConfig)
    xai: XAIProviderConfig = Field(default_factory=XAIProviderConfig)
    gemini: GeminiProviderConfig = Field(default_factory=GeminiProviderConfig)


class AIConfig(BaseModel):
    primary: str = "anthropic"
    thinking_provider: str = "anthropic"
    fallback_chain: list[str] = Field(
        default_factory=lambda: ["anthropic", "openai", "groq", "ollama"]
    )
    providers: ProvidersConfig = Field(default_factory=ProvidersConfig)


class DockerConfig(BaseModel):
    kali_image: str = "saber-kali:latest"
    container_name: str = "saber-kali"
    auto_build: bool = True
    #: Host path to build context (folder containing Dockerfile). Empty = auto-detect
    #: `docker/containers` upward from cwd, or env SABER_DOCKER_BUILD_CONTEXT.
    build_context: str = ""
    dockerfile: str = "Dockerfile"
    command_timeout: int = 600
    #: Before `saber start`, ensure docker compose stack is up (see compose_file).
    compose_auto_up: bool = True
    #: Path to docker-compose.yml. Empty = auto-detect `docker/docker-compose.yml` from cwd
    #: or env SABER_DOCKER_COMPOSE.
    compose_file: str = ""
    #: Network mode for the sandbox container. Use 'bridge' for isolation or 'host' if required.
    network_mode: str = "bridge"
    #: Run container privileged. Default False for safer sandboxing.
    privileged: bool = False


class ExecutorConfig(BaseModel):
    """Configuration for host or container execution."""
    type: str = "container"  # "container" or "host"
    safe_mode: bool = True
    #: If not empty, only these tools can be executed in host mode.
    allowed_tools: list[str] = Field(default_factory=list)
    #: Blocked commands/patterns (e.g. rm, dd, mkfs).
    blocked_commands: list[str] = Field(
        default_factory=lambda: [
            "rm",
            "dd",
            "mkfs",
            "shutdown",
            "reboot",
            "sudo",
            "su",
        ]
    )
    #: Blocked paths for file operations or redirects.
    protected_paths: list[str] = Field(
        default_factory=lambda: [
            "/etc",
            "/root",
            "/boot",
            "/var/log",
            "/home/*/.ssh",
            "/home/*/.bashrc",
        ]
    )


class CaidoConfig(BaseModel):
    #: Web UI / proxy listener (browser, docs).
    url: str = "http://127.0.0.1:8080"
    #: Legacy REST assumption — prefer `graphql_url` for API access.
    api_url: str = "http://127.0.0.1:7070"
    #: Caido GraphQL endpoint (see https://docs.caido.io/app/concepts/graphql).
    graphql_url: str = "http://127.0.0.1:8080/graphql"
    #: When false, `caido_*` tools are skipped with a clear message (host API, not Docker).
    enabled: bool = True


class SearXNGConfig(BaseModel):
    url: str = "http://localhost:8888"


class ChromaDBConfig(BaseModel):
    url: str = "http://localhost:8000"


class AgentConfig(BaseModel):
    max_iterations: int = 500
    checkpoint_interval: int = 5
    self_eval_interval: int = 10
    compress_interval: int = 15
    max_specialist_agents: int = 5
    allow_destructive: bool = False
    #: When false, AI-generated exploit payloads are not executed automatically.
    #: Payloads will be recorded for manual review/approval instead.
    allow_auto_exploit: bool = False
    fp_threshold: float = 0.7
    dedup_similarity: float = 0.75
    reflection_interval: int = 15
    consistency_calls: int = 2
    repeat_tool_limit: int = 2
    #: Enable extra tactical reasoning in RECON/ANALYZE phases.
    deep_think_enabled: bool = True
    #: Iteration cadence for deep thinking in RECON/ANALYZE.
    deep_think_interval: int = 3
    #: Enable external research enrichment in RECON/ANALYZE phases.
    research_enabled: bool = True
    #: Iteration cadence for research in RECON/ANALYZE.
    research_interval: int = 4
    #: Max SearXNG rows to ingest per research call.
    research_top_k: int = 5


class BrowserConfig(BaseModel):
    headless: bool = True
    stealth: bool = True
    proxy: str = "http://127.0.0.1:8080"
    timeout: int = 30_000


class WorkspaceConfig(BaseModel):
    base_dir: str = str(SABER_HOME / "workspace")
    auto_screenshot: bool = True
    save_raw_output: bool = True


class ReportConfig(BaseModel):
    default_format: str = "markdown"
    include_screenshots: bool = True
    cvss_scoring: bool = True


class KnowledgeConfig(BaseModel):
    enabled: bool = True
    max_context_chars: int = 6000


class PromptsConfig(BaseModel):
    """Prompt profile and knowledge injection for AI calls."""

    profile: str = "default"
    use_airecon_knowledge: bool = True
    inject_phase_prompts: bool = True


class CustomToolsConfig(BaseModel):
    """Configuration for external security tools."""
    ppmap_path: str = ""  # Resolved via system PATH; set only for custom installs


class SaberConfig(BaseModel):
    version: str = "1.0"
    ai: AIConfig = Field(default_factory=AIConfig)
    docker: DockerConfig = Field(default_factory=DockerConfig)
    executor: ExecutorConfig = Field(default_factory=ExecutorConfig)
    caido: CaidoConfig = Field(default_factory=CaidoConfig)
    searxng: SearXNGConfig = Field(default_factory=SearXNGConfig)
    chromadb: ChromaDBConfig = Field(default_factory=ChromaDBConfig)
    agent: AgentConfig = Field(default_factory=AgentConfig)
    browser: BrowserConfig = Field(default_factory=BrowserConfig)
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
    knowledge: KnowledgeConfig = Field(default_factory=KnowledgeConfig)
    prompts: PromptsConfig = Field(default_factory=PromptsConfig)
    custom_tools: CustomToolsConfig = Field(default_factory=CustomToolsConfig)


def load_config() -> SaberConfig:
    """Load config from ~/.saber/config.json, creating defaults if missing."""
    if CONFIG_PATH.exists():
        raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        return SaberConfig.model_validate(raw)
    return SaberConfig()


def save_config(config: SaberConfig) -> None:
    """Persist config to ~/.saber/config.json."""
    SABER_HOME.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(
        config.model_dump_json(indent=2),
        encoding="utf-8",
    )


def get_nested(config: SaberConfig, dotted_key: str) -> Any:
    """Retrieve a nested config value via dotted path (e.g. 'ai.primary')."""
    obj: Any = config
    for part in dotted_key.split("."):
        if isinstance(obj, BaseModel):
            obj = getattr(obj, part)
        elif isinstance(obj, dict):
            obj = obj[part]
        else:
            raise KeyError(dotted_key)
    return obj


def set_nested(config: SaberConfig, dotted_key: str, value: Any) -> None:
    """Set a nested config value via dotted path."""
    parts = dotted_key.split(".")
    obj: Any = config
    for part in parts[:-1]:
        obj = getattr(obj, part)
    setattr(obj, parts[-1], value)
