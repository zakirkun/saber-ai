"""ToolRegistry — maps tool names to command templates and metadata."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

import structlog

logger = structlog.get_logger()


@dataclass
class ToolDef:
    name: str
    command: str
    description: str = ""
    timeout: int = 300
    required_packages: list[str] = field(default_factory=list)
    output_parser: str = ""
    category: str = ""
    install_commands: list[str] = field(default_factory=list)
    run_commands: list[str] = field(default_factory=list)
    project_url: str = ""
    source: str = "builtin"
    display_name: str = ""
    supported_os: list[str] = field(default_factory=list)
    requires_root: bool = False
    requires_go: bool = False
    requires_ruby: bool = False
    requires_java: bool = False
    requires_docker: bool = False
    tags: list[str] = field(default_factory=list)
    virtual: bool = False


_BUILTIN_TOOLS: list[ToolDef] = [
    ToolDef(name="nmap", command="nmap", description="Network scanner", timeout=600, category="recon"),
    ToolDef(name="masscan", command="masscan", description="Fast port scanner", timeout=300, category="recon"),
    ToolDef(name="rustscan", command="rustscan", description="Fast Rust port scanner", timeout=300, category="recon"),
    ToolDef(name="subfinder", command="subfinder", description="Subdomain discovery", timeout=300, category="recon"),
    ToolDef(name="amass", command="amass enum", description="Attack surface mapping", timeout=600, category="recon"),
    ToolDef(name="dnsx", command="dnsx", description="DNS resolution/probing", timeout=120, category="recon"),
    ToolDef(name="httpx", command="httpx", description="HTTP probing", timeout=300, category="recon"),
    ToolDef(name="nuclei", command="nuclei", description="Vulnerability scanner", timeout=900, category="analyze"),
    ToolDef(name="nikto", command="nikto", description="Web server scanner", timeout=600, category="analyze"),
    ToolDef(name="whatweb", command="whatweb", description="Technology fingerprinting", timeout=120, category="recon"),
    ToolDef(name="sqlmap", command="sqlmap", description="SQL injection tool", timeout=600, category="exploit"),
    ToolDef(name="ghauri", command="ghauri", description="Advanced SQLi detection", timeout=600, category="exploit"),
    ToolDef(name="ffuf", command="ffuf", description="Web fuzzer", timeout=600, category="analyze"),
    ToolDef(name="feroxbuster", command="feroxbuster", description="Directory bruteforcer", timeout=600, category="analyze"),
    ToolDef(name="gobuster", command="gobuster", description="Directory/DNS bruteforcer", timeout=600, category="analyze"),
    ToolDef(name="hydra", command="hydra", description="Network login cracker", timeout=600, category="exploit"),
    ToolDef(name="dirsearch", command="dirsearch", description="Directory scanner", timeout=600, category="analyze"),
    ToolDef(name="katana", command="katana", description="Web crawler", timeout=300, category="recon"),
    ToolDef(name="naabu", command="naabu", description="Port scanner", timeout=300, category="recon"),
    ToolDef(name="testssl", command="testssl.sh", description="TLS/SSL testing", timeout=300, category="analyze"),
    ToolDef(name="sslscan", command="sslscan", description="SSL scanner", timeout=120, category="analyze"),
    ToolDef(name="wpscan", command="wpscan", description="WordPress scanner", timeout=600, category="analyze"),
    ToolDef(name="dalfox", command="dalfox", description="XSS scanner", timeout=600, category="exploit"),
    ToolDef(name="commix", command="commix", description="Command injection", timeout=600, category="exploit"),
    ToolDef(name="ppmap", command="ppmap", description="Prototype Pollution scanner", timeout=300, category="exploit"),
    ToolDef(name="arjun", command="arjun", description="Parameter discovery", timeout=300, category="analyze"),
    ToolDef(name="gitleaks", command="gitleaks", description="Secret scanning", timeout=300, category="analyze"),
    ToolDef(name="trufflehog", command="trufflehog", description="Secret scanning", timeout=300, category="analyze"),
    ToolDef(name="semgrep", command="semgrep", description="SAST scanner", timeout=600, category="analyze"),
    ToolDef(name="schemathesis", command="schemathesis", description="API fuzzing", timeout=600, category="api"),
    ToolDef(name="waybackurls", command="waybackurls", description="Wayback Machine URLs", timeout=120, category="recon"),
    ToolDef(name="gau", command="gau", description="Get All URLs", timeout=120, category="recon"),
    ToolDef(name="jwt_tool", command="jwt_tool", description="JWT testing", timeout=120, category="exploit"),
    ToolDef(name="shodan", command="shodan", description="Shodan CLI", timeout=120, category="recon"),
    ToolDef(name="curl", command="curl", description="HTTP client", timeout=60, category="utility"),
    ToolDef(name="wget", command="wget", description="File downloader", timeout=120, category="utility"),
    ToolDef(
        name="caido_list_requests",
        command="caido_list_requests",
        description="List proxy requests from Caido",
        timeout=120,
        category="proxy",
        source="caido",
        virtual=True,
    ),
    ToolDef(
        name="caido_send_request",
        command="caido_send_request",
        description="Replay request through Caido proxy",
        timeout=120,
        category="proxy",
        source="caido",
        virtual=True,
    ),
    ToolDef(
        name="caido_automate",
        command="caido_automate",
        description="Automate fuzzing via Caido",
        timeout=300,
        category="proxy",
        source="caido",
        virtual=True,
    ),
    ToolDef(
        name="caido_get_findings",
        command="caido_get_findings",
        description="Fetch findings from Caido",
        timeout=120,
        category="proxy",
        source="caido",
        virtual=True,
    ),
    ToolDef(
        name="caido_intercept",
        command="caido_intercept",
        description="Control Caido intercept",
        timeout=120,
        category="proxy",
        source="caido",
        virtual=True,
    ),
    ToolDef(
        name="caido_sitemap",
        command="caido_sitemap",
        description="Browse Caido sitemap",
        timeout=120,
        category="proxy",
        source="caido",
        virtual=True,
    ),
    ToolDef(
        name="caido_set_scope",
        command="caido_set_scope",
        description="Set Caido scope allow/deny list",
        timeout=120,
        category="proxy",
        source="caido",
        virtual=True,
    ),
    ToolDef(
        name="searxng_search",
        command="searxng_search",
        description="Search web via SearXNG",
        timeout=60,
        category="intel",
        source="searxng",
        virtual=True,
    ),
    ToolDef(
        name="searxng_target_intel",
        command="searxng_target_intel",
        description="Gather target intel via SearXNG",
        timeout=60,
        category="intel",
        source="searxng",
        virtual=True,
    ),
    ToolDef(
        name="searxng_exploit_search",
        command="searxng_exploit_search",
        description="Search exploit references via SearXNG",
        timeout=60,
        category="intel",
        source="searxng",
        virtual=True,
    ),
]


class ToolRegistry:
    """Manages available pentest tools and their command templates."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDef] = {}
        self._unavailable: set[str] = set()  # Tools not found on system
        self._load_builtins()

    def check_availability(self) -> dict[str, bool]:
        """Check which registered tools are available on the system.

        Uses ``shutil.which`` to probe the system PATH.  Missing tools
        are recorded so the engine can skip them gracefully.
        """
        import shutil

        status: dict[str, bool] = {}
        for name, tool in self._tools.items():
            if tool.virtual:
                status[name] = True
                self._unavailable.discard(name)
                continue

            binary = tool.command.split()[0]  # e.g. "amass enum" → "amass"
            found = shutil.which(binary) is not None
            status[name] = found
            if not found:
                self._unavailable.add(name)
                logger.warning("tool_unavailable", tool=name, binary=binary)
            else:
                self._unavailable.discard(name)
        avail = sum(1 for v in status.values() if v)
        logger.info("tool_availability_check", total=len(status), available=avail,
                     missing=len(status) - avail)
        return status

    def is_available(self, name: str) -> bool:
        """Return True if the tool is installed on the system."""
        return name not in self._unavailable

    @property
    def available_tools(self) -> list[ToolDef]:
        """Return only tools that passed the availability check."""
        return [t for n, t in self._tools.items() if n not in self._unavailable]

    def _load_builtins(self) -> None:
        for tool in _BUILTIN_TOOLS:
            self._tools[tool.name] = tool

    @staticmethod
    def _safe_bool(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return bool(value)

    @staticmethod
    def _normalize_str_list(value: Any) -> list[str]:
        if isinstance(value, list):
            return [str(v).strip() for v in value if str(v).strip()]
        if isinstance(value, str):
            s = value.strip()
            return [s] if s else []
        return []

    @staticmethod
    def _binary_from_shell(command: str) -> str:
        s = (command or "").strip()
        if not s:
            return ""

        # Handle wrappers like "cd foo && tool -h" or "cd foo; tool -h".
        parts = [p.strip() for p in re.split(r"&&|;", s) if p.strip()]
        candidate = parts[-1] if parts else s

        if candidate.startswith("sudo "):
            candidate = candidate[5:].strip()
        if candidate.startswith("doas "):
            candidate = candidate[5:].strip()

        token = candidate.split()[0] if candidate else ""
        token = token.strip("'\"")
        if not token:
            return ""

        if token in {"cd", "echo", "printf", "export", "set"}:
            return ""

        # Keep command names only (avoid paths with shell expansions).
        if any(ch in token for ch in "|><$`"):
            return ""
        return token

    def merge_from_tools_meta(self, store: Any) -> int:
        """Register extra CLI tool names from vendored tools_meta.json categories."""
        from saber.knowledge.store import KnowledgeStore

        if not isinstance(store, KnowledgeStore) or not store.enabled:
            return 0
        data = store.get_raw("tools_meta.json")
        if not isinstance(data, dict):
            return 0
        categories = data.get("categories")
        if not isinstance(categories, dict):
            return 0
        added = 0
        for cat_name, sub in categories.items():
            if not isinstance(sub, dict):
                continue
            cat_slug = str(cat_name).replace(" ", "_")[:48]
            for _sub_name, tools in sub.items():
                if not isinstance(tools, list):
                    continue
                for t in tools:
                    if not isinstance(t, str) or not t.strip():
                        continue
                    name = t.strip().split()[0]
                    if name in self._tools:
                        continue
                    self._tools[name] = ToolDef(
                        name=name,
                        command=name,
                        description=f"tools_meta/{cat_slug}",
                        timeout=300,
                        category=cat_slug,
                        source="tools_meta",
                    )
                    added += 1
        logger.info("tools_meta_merged", added=added)
        return added

    def merge_from_hackingtool_catalog(self, catalog: dict[str, Any] | None = None) -> int:
        """Register tools from vendored hackingtool normalized catalog."""
        if catalog is None:
            try:
                from saber.tools.hackingtool_catalog import load_catalog

                catalog = load_catalog()
            except Exception as exc:
                logger.warning("hackingtool_catalog_load_failed", error=str(exc))
                return 0

        if not isinstance(catalog, dict):
            return 0

        tools_raw = catalog.get("tools")
        if not isinstance(tools_raw, list):
            return 0

        added = 0
        for row in tools_raw:
            if not isinstance(row, dict):
                continue

            name = str(row.get("name", "")).strip()
            if not name:
                continue

            install_commands = self._normalize_str_list(row.get("install_commands"))
            run_commands = self._normalize_str_list(row.get("run_commands"))
            command = str(row.get("command", "")).strip()
            if not command and run_commands:
                command = self._binary_from_shell(run_commands[0])
            if not command:
                command = name

            category = str(row.get("category", "")).strip() or "hackingtool"
            description = str(row.get("description", "")).strip()

            tool = ToolDef(
                name=name,
                command=command,
                description=description,
                timeout=int(row.get("timeout", 300) or 300),
                category=category,
                install_commands=install_commands,
                run_commands=run_commands,
                project_url=str(row.get("project_url", "")).strip(),
                source=str(row.get("source", "hackingtool")).strip() or "hackingtool",
                display_name=str(row.get("display_name", "")).strip(),
                supported_os=self._normalize_str_list(row.get("supported_os")),
                requires_root=self._safe_bool(row.get("requires_root", False)),
                requires_go=self._safe_bool(row.get("requires_go", False)),
                requires_ruby=self._safe_bool(row.get("requires_ruby", False)),
                requires_java=self._safe_bool(row.get("requires_java", False)),
                requires_docker=self._safe_bool(row.get("requires_docker", False)),
                tags=self._normalize_str_list(row.get("tags")),
            )

            existing = self._tools.get(name)
            if existing is None:
                self._tools[name] = tool
                added += 1
                continue

            # Enrich existing metadata without clobbering known-good builtins.
            if not existing.install_commands and tool.install_commands:
                existing.install_commands = tool.install_commands
            if not existing.run_commands and tool.run_commands:
                existing.run_commands = tool.run_commands
            if not existing.project_url and tool.project_url:
                existing.project_url = tool.project_url
            if not existing.display_name and tool.display_name:
                existing.display_name = tool.display_name
            if not existing.description and tool.description:
                existing.description = tool.description
            if existing.source == "builtin" and tool.source:
                existing.source = tool.source
            if not existing.tags and tool.tags:
                existing.tags = tool.tags

        logger.info("hackingtool_catalog_merged", added=added, total=len(tools_raw))
        return added

    def register(self, tool: ToolDef) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> ToolDef | None:
        return self._tools.get(name)

    def resolve_command(
        self, tool_name: str, args_template: str, variables: dict[str, str]
    ) -> str | None:
        tool = self._tools.get(tool_name)
        if not tool:
            return None
        args = args_template
        for key, val in variables.items():
            args = args.replace(f"{{{key}}}", val)
        return f"{tool.command} {args}".strip()

    def list_by_category(self, category: str) -> list[ToolDef]:
        return [t for t in self._tools.values() if t.category == category]

    def list_all(self) -> list[ToolDef]:
        return list(self._tools.values())

    def search(self, query: str) -> list[ToolDef]:
        q = query.lower()
        return [
            t for t in self._tools.values()
            if q in t.name.lower() or q in t.description.lower() or q in t.category.lower()
        ]

    @property
    def count(self) -> int:
        return len(self._tools)
